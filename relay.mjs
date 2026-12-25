#!/usr/bin/env node
// Server-only relay for unmodified KDE Connect apps. No dependencies; runs on Node or Bun.
//
// Every device adds this server under "Add devices by IP". When a device announces
// itself (UDP 1716), the relay learns its address and introduces it to its peers:
//
//   1. relay -> A   UDP: "I am B, connect to me on port P_B"
//   2. A -> relay   TCP: A's plaintext connection packet, then TLS (A is TLS server)
//   3. relay -> B   TCP: A's packet is forwarded, then bytes are piped both ways
//
// TLS runs between A and B, so the relay never sees decrypted traffic.
// File transfers are extra TCP connections to ports 1739-1764 of "the peer", which is
// the relay; it finds the sender among the devices linked to the receiver.
import dgram from 'node:dgram'
import fs from 'node:fs'
import net from 'node:net'
import { parseArgs } from 'node:util'

const UDP_PORT = 1716
const FIRST_PORT = 1716, LAST_PORT = 1738 // one listening port per device
const FIRST_PAYLOAD_PORT = 1739, LAST_PAYLOAD_PORT = 1764
const MAX_LINE = 512 * 1024
const PACE = 1700 // apps drop contacts from one IP that arrive within 0.5-1 s
const BURST = 1000 // a device announces from all its interfaces at once
const RETRY_MIN = Number(process.env.RETRY_MIN_MS ?? 5000), RETRY_MAX = 60_000
const EAGER = 15 * 60_000 // keep retrying at RETRY_MIN this long: devices often return without announcing it
const CLEAN_CLOSE_DELAY = 15_000 // maybe replaced by a direct link: don't rush
const SILENT = 10_000 // sent to a device this long after it last spoke: maybe dead
const ID_RE = /^[a-zA-Z0-9_-]{32,38}$/

const log = (...args) => console.log(new Date().toISOString(), ...args)
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
const ipv4 = address => address.replace(/^::ffff:/, '')
const printable = value => String(value ?? '').replace(/[^\p{L}\p{N}\p{P}\p{S} ]/gu, '').slice(0, 32)

function deferred() {
  const d = {}
  d.promise = new Promise((resolve, reject) => Object.assign(d, { resolve, reject }))
  return d
}

async function withTimeout(promise, ms, message) {
  let timer
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms) })
  try { return await Promise.race([promise, timeout]) } finally { clearTimeout(timer) }
}

function parseIdentity(data) {
  try {
    const packet = JSON.parse(data.toString('utf8'))
    if (packet.type === 'kdeconnect.identity' && typeof packet.body.deviceId === 'string' && ID_RE.test(packet.body.deviceId)) return packet
  } catch {}
  return null
}

function prepare(socket) {
  socket.setNoDelay(true)
  socket.setKeepAlive(true, 15_000)
  socket.on('error', error => { socket.lastError = error })
}

function hangUp(socket) {
  socket.end()
  setTimeout(() => socket.destroy(), 1000).unref()
}

// Reads one line; whatever follows it stays available as socket.rest
function readLine(socket) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0)
    const done = (error, line) => {
      clearTimeout(timer)
      socket.off('data', onData).off('close', onClose).off('end', onClose)
      socket.pause()
      error ? reject(error) : resolve(line)
    }
    const onClose = () => done(new Error('closed'))
    const onData = chunk => {
      buffer = Buffer.concat([buffer, chunk])
      const end = buffer.indexOf(10)
      if (end >= 0) {
        socket.rest = buffer.subarray(end + 1)
        done(null, buffer.subarray(0, end + 1))
      } else if (buffer.length > MAX_LINE) done(new Error('line too long'))
    }
    const timer = setTimeout(() => done(new Error('no data')), 10_000)
    socket.on('data', onData).on('close', onClose).on('end', onClose)
    socket.resume()
  })
}

// Copies src to dst with backpressure
function pump(src, dst, onChunk, onEnd) {
  const forward = chunk => {
    onChunk?.()
    if (!dst.write(chunk)) {
      src.pause()
      dst.once('drain', () => src.resume())
    }
  }
  src.on('data', forward)
  src.on('end', onEnd)
  if (src.rest?.length) forward(src.rest)
  src.rest = null
  src.resume()
}

class Device {
  addrs = [] // best first: the one that last worked, then the most recent
  sources = [] // where its connections come from: not in addrs if a gateway or NAT sits in between
  burst = []
  identity = null // last announcement
  tcpPort = 1716
  touched = 0
  tail = Promise.resolve()

  constructor(id, port) {
    this.id = id
    this.port = port
    this.name = id.slice(0, 8)
  }

  setIdentity(packet) {
    this.identity = packet
    const { tcpPort, deviceName } = packet.body
    this.tcpPort = Number.isInteger(tcpPort) && tcpPort >= 1716 && tcpPort <= 1764 ? tcpPort : 1716
    this.name = printable(deviceName) || this.id.slice(0, 8)
  }

  // Dials the device, remembering which address works
  async dial(relay, address, port, timeout) {
    const socket = await relay.dial(address, port, timeout)
    this.good = address
    this.sortAddrs()
    return socket
  }

  sortAddrs() {
    if (this.addrs.includes(this.good)) this.addrs = [this.good, ...this.addrs.filter(a => a !== this.good)]
  }

  address(round) {
    const older = this.addrs.slice(1)
    return round % 4 !== 3 || !older.length ? this.addrs[0] : older[(round - 3) / 4 % older.length]
  }

  async lock() {
    const { promise, resolve } = deferred()
    const previous = this.tail
    this.tail = previous.then(() => promise)
    await previous
    return resolve
  }

  pace() {
    return sleep(Math.max(0, this.touched + PACE - Date.now()))
  }
}

// A spliced control connection between two devices
class Link {
  reason = null
  clean = false
  ended = deferred()
  bothSpoke = deferred()

  constructor(a, aSocket, aAddress, b, bSocket, bAddress) {
    const end = (device, socket, address) => ({ device, socket, address, heard: 0, sent: 0 })
    this.ends = [end(a, aSocket, aAddress), end(b, bSocket, bAddress)]
    this.ends.forEach((from, i) => {
      const to = this.ends[1 - i]
      from.socket.on('close', () => this.close(`lost ${from.device.name}${from.socket.lastError ? `: ${from.socket.lastError.code}` : ''}`))
      pump(from.socket, to.socket, () => {
        from.heard = to.sent = Date.now()
        if (to.heard) this.bothSpoke.resolve()
      }, () => this.close(`closed by ${from.device.name}`, true))
      if (from.socket.destroyed) this.close(`lost ${from.device.name}`)
    })
  }

  end(device) {
    return this.ends.find(e => e.device === device)
  }

  peer(device) {
    return this.ends.find(e => e.device !== device)
  }

  close(reason, clean = false) {
    if (this.reason !== null) return
    this.reason = reason
    this.clean = clean
    this.ends.forEach(e => hangUp(e.socket))
    this.ended.resolve()
  }
}

class Pair {
  link = null
  swap = 0 // which role order worked last
  wakeUp = deferred()

  constructor(relay, a, b) {
    this.relay = relay
    this.devices = [a, b]
  }

  get label() {
    return this.devices.map(d => d.name).join(' <-> ')
  }

  async run() {
    let attempt = 0, delay = RETRY_MIN, eagerUntil = Date.now() + EAGER
    for (;;) {
      this.wakeUp = deferred()
      let wait = null
      if (this.devices.every(d => d.addrs.length)) {
        try {
          const link = await this.connect(attempt)
          log(`${this.label}: linked`)
          this.relay.retryPeers(this)
          await link.ended.promise
          this.link = null
          log(`${this.label}: link ended (${link.reason})`)
          attempt = 0
          delay = RETRY_MIN
          eagerUntil = Date.now() + EAGER
          wait = link.clean ? CLEAN_CLOSE_DELAY : 1000
        } catch (error) {
          this.link = null
          log(`${this.label}: attempt failed: ${error.message}`)
          attempt++
          wait = delay
          if (Date.now() > eagerUntil) delay = Math.min(delay * 2, RETRY_MAX)
        }
      }
      let timer
      const woken = await Promise.race([
        this.wakeUp.promise.then(() => true),
        new Promise(resolve => { if (wait !== null) timer = setTimeout(resolve, wait, false) }),
      ])
      clearTimeout(timer)
      if (woken) {
        delay = RETRY_MIN
        eagerUntil = Date.now() + EAGER
      }
    }
  }

  async connect(attempt) {
    // Swap roles after a failure; every fourth round, try an older address
    const [dialer, acceptor] = (attempt + this.swap) % 2 === 0 ? this.devices : this.devices.toReversed()
    // Always lock in the same order, so pairs cannot deadlock
    const unlock = []
    for (const device of this.devices) unlock.push(await device.lock())
    const sockets = []
    try {
      const round = Math.floor(attempt / 2)
      const from = dialer.address(round)
      const to = acceptor.address(round)
      if (from === to) throw new Error(`both devices are behind ${from}`)
      await dialer.pace()
      await acceptor.pace()
      const { socket, line } = await this.relay.invite(dialer, from, acceptor)
      sockets.push(socket)
      const source = ipv4(socket.remoteAddress ?? from)
      dialer.sources = [source, ...dialer.sources.filter(a => a !== source)].slice(0, 4)
      const out = await acceptor.dial(this.relay, to, acceptor.tcpPort)
      sockets.push(out)
      out.write(line)
      const link = this.link = new Link(dialer, socket, from, acceptor, out, to)
      // Hold both devices until the TLS handshake had time to finish
      await Promise.race([link.bothSpoke.promise, link.ended.promise, sleep(8000)])
      if (link.ends.every(e => e.heard)) await Promise.race([link.ended.promise, sleep(1500)])
      else link.close('handshake timed out')
      if (link.reason !== null) throw new Error(`handshake failed (${link.reason})`)
      this.swap = (attempt + this.swap) % 2
      return link
    } catch (error) {
      sockets.forEach(s => s.destroy())
      throw error
    } finally {
      dialer.touched = acceptor.touched = Date.now()
      unlock.forEach(release => release())
    }
  }
}

class Relay {
  invites = new Map() // "dialer acceptor" -> deferred
  unknown = new Set()
  pairs = []

  constructor(bind, ids, statePath) {
    if (ids.length > LAST_PORT - FIRST_PORT + 1) throw new Error('too many devices')
    this.bind = bind
    this.statePath = statePath
    this.devices = new Map(ids.map((id, i) => [id, new Device(id, FIRST_PORT + i)]))
    const list = [...this.devices.values()]
    list.forEach((a, i) => list.slice(i + 1).forEach(b => this.pairs.push(new Pair(this, a, b))))
  }

  async start() {
    this.load()
    this.udp = dgram.createSocket('udp4')
    this.udp.on('message', (data, from) => this.onAnnouncement(data, from.address))
    await new Promise((resolve, reject) => {
      this.udp.once('error', reject)
      this.udp.bind(UDP_PORT, this.bind, resolve)
    })
    this.udp.on('error', error => log(`UDP error: ${error.message}`))
    for (const device of this.devices.values()) await this.listen(device.port, s => this.onControl(device, s))
    for (let port = FIRST_PAYLOAD_PORT; port <= LAST_PAYLOAD_PORT; port++) await this.listen(port, s => this.onPayload(port, s))
    this.pairs.forEach(pair => pair.run())
    log(`listening on ${this.bind} for ${this.devices.size} approved device(s)`)
  }

  listen(port, handler) {
    return new Promise((resolve, reject) => {
      const server = net.createServer({ allowHalfOpen: true, pauseOnConnect: true }, socket => {
        prepare(socket)
        handler(socket).catch(() => socket.destroy())
      })
      server.once('error', reject)
      server.listen(port, this.bind, resolve)
    })
  }

  // --- saved addresses, so a restart does not need new announcements ---
  load() {
    try {
      for (const [id, saved] of Object.entries(JSON.parse(fs.readFileSync(this.statePath, 'utf8')))) {
        const device = this.devices.get(id)
        if (!device || !Array.isArray(saved.addrs)) continue
        device.setIdentity(saved.identity)
        device.addrs = saved.addrs
      }
    } catch (error) {
      if (error.code !== 'ENOENT') log(`cannot load state: ${error.message}`)
    }
  }

  save() {
    const known = [...this.devices.values()].filter(d => d.identity)
    try {
      fs.writeFileSync(`${this.statePath}.tmp`, JSON.stringify(Object.fromEntries(known.map(d => [d.id, { identity: d.identity, addrs: d.addrs }]))))
      fs.renameSync(`${this.statePath}.tmp`, this.statePath)
    } catch (error) {
      log(`cannot save state: ${error.message}`)
    }
  }

  // --- announcements ---
  onAnnouncement(data, address) {
    const packet = parseIdentity(data)
    if (!packet) return
    const id = packet.body.deviceId
    const device = this.devices.get(id)
    if (!device) {
      if (!this.unknown.has(id) && this.unknown.size < 100) {
        this.unknown.add(id)
        log(`ignored unapproved device ${id} (${printable(packet.body.deviceName)}) from ${address}`)
      }
      return
    }
    device.setIdentity(packet)
    if (!device.burst.length) setTimeout(() => this.announced(device), BURST)
    if (!device.burst.includes(address) && device.burst.length < 8) device.burst.push(address)
  }

  announced(device) {
    const burst = device.burst
    device.burst = []
    if (burst.some(a => !device.addrs.includes(a))) log(`${device.name} is at ${burst.join(', ')}`)
    device.addrs = [...burst, ...device.addrs.filter(a => !burst.includes(a))].slice(0, 4)
    if (burst.includes(device.good)) device.sortAddrs()
    this.save()
    for (const pair of this.pairs) {
      if (!pair.devices.includes(device)) continue
      const end = pair.link?.end(device)
      if (end && !burst.includes(end.address)) pair.link.close(`${device.name} moved`)
      // Same address, but it never reacted to recent traffic: relink rather than wait for TCP to give up
      else if (end && end.sent > end.heard + SILENT) pair.link.close(`${device.name} came back`)
      pair.wakeUp.resolve()
    }
  }

  // Both devices of this pair are reachable: retry their other missing links now
  retryPeers(pair) {
    for (const other of this.pairs) {
      if (other !== pair && !other.link && other.devices.some(d => pair.devices.includes(d))) other.wakeUp.resolve()
    }
  }

  // --- control connections ---
  // Announces acceptor to dialer; returns the connection dialer opens in response
  async invite(dialer, address, acceptor) {
    const key = `${dialer.id} ${acceptor.id}`
    const invite = deferred()
    this.invites.set(key, invite)
    const { identity } = acceptor
    const packet = { ...identity, body: { ...identity.body, tcpPort: acceptor.port } }
    try {
      this.udp.send(`${JSON.stringify(packet)}\n`, UDP_PORT, address, () => {})
      return await withTimeout(invite.promise, 4000, `${dialer.name} did not connect back (UDP 1716 to ${address})`)
    } finally {
      this.invites.delete(key)
    }
  }

  dial(host, port, timeout = 4000) {
    const failure = `cannot reach ${host} on TCP ${port}`
    return new Promise((resolve, reject) => {
      const localAddress = this.bind === '0.0.0.0' ? undefined : this.bind
      const socket = net.connect({ host, port, localAddress, allowHalfOpen: true })
      const fail = () => {
        clearTimeout(timer)
        socket.destroy()
        reject(new Error(failure))
      }
      const timer = setTimeout(fail, timeout)
      socket.once('error', fail)
      socket.once('connect', () => {
        clearTimeout(timer)
        socket.off('error', fail)
        prepare(socket)
        resolve(socket)
      })
    })
  }

  async onControl(acceptor, socket) {
    const line = await readLine(socket)
    const body = parseIdentity(line)?.body
    const key = `${body?.deviceId} ${acceptor.id}`
    const invite = this.invites.get(key)
    if (!invite || (body.targetDeviceId ?? acceptor.id) !== acceptor.id) return socket.destroy()
    this.invites.delete(key)
    invite.resolve({ socket, line })
  }

  // --- file transfers ---
  async onPayload(port, socket) {
    const source = ipv4(socket.remoteAddress ?? '')
    // The sender has just told the receiver to connect, so it is the peer that spoke last
    const known = d => d.addrs.includes(source) || d.sources.includes(source)
    const candidates = this.pairs.flatMap(({ link }) => (link?.ends ?? [])
      .map(e => ({ receiver: e.device, ...link.peer(e.device) })))
      .sort((a, b) => b.heard - a.heard)
    let senders = candidates.filter(c => known(c.receiver))
    // A receiver behind a gateway we have not seen yet: go by who spoke in the last seconds
    if (!senders.length) senders = candidates.filter(c => c.heard > Date.now() - SILENT)
    for (const sender of senders) {
      let out
      // Be quick: Android stops waiting for the receiver after 10 s
      for (const address of new Set([...sender.device.addrs.slice(0, 2), sender.address])) {
        try { out = await sender.device.dial(this, address, port, 2000); break } catch {}
      }
      if (!out) continue
      log(`transfer ${sender.device.name} -> ${sender.receiver.name}`)
      for (const [src, dst] of [[socket, out], [out, socket]]) {
        pump(src, dst, null, () => dst.end())
        // Cut short: tell the other side. Already complete: let it flush, even if src errored afterwards
        src.on('close', () => { src.lastError && !src.readableEnded ? dst.destroy() : dst.end() })
        if (src.destroyed) dst.destroy()
      }
      return
    }
    if (senders.length) log(`no sender found for a transfer to ${source} on port ${port}`)
    socket.destroy()
  }
}

function readIds(path) {
  const ids = new Set()
  fs.readFileSync(path, 'utf8').split('\n').forEach((line, i) => {
    const id = line.split('#')[0].trim()
    if (!id) return
    if (!ID_RE.test(id)) throw new Error(`${path}:${i + 1}: not a KDE Connect device ID`)
    ids.add(id)
  })
  return [...ids]
}

const { values: options } = parseArgs({
  options: {
    devices: { type: 'string', default: 'devices.txt' }, // one approved device ID per line
    state: { type: 'string', default: 'state.json' }, // remembers device addresses
    bind: { type: 'string', default: '0.0.0.0' }, // IPv4 address to use
  },
})
try {
  await new Relay(options.bind, readIds(options.devices), options.state).start()
} catch (error) {
  console.error(error.message)
  process.exit(1)
}
