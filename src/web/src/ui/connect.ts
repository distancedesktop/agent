import type { Display, ConnectPayload } from '../types'
import { el, toast } from '../util'
import { authenticate, chooseReconnectDisplay, deletePairing, loadLastDisplay, loadPairingRecord, pairWithAgent, saveLastDisplay } from '../pairing'

export interface ConnectDeps {
  /** Connect + fetch the display list. Resolves with displays or rejects. */
  connectAndList: (payload: ConnectPayload) => Promise<Display[]>
  /** Begin streaming a chosen display. */
  startStream: (displayId: number, onError?: (err: Error) => void) => void
  /** Called once a connection succeeds. */
  onConnected?: (payload: ConnectPayload) => void
  /** Test seam for pairing storage/network operations. Production uses the real implementations. */
  pairing?: Partial<{
    authenticate: typeof authenticate
    deletePairing: typeof deletePairing
    loadLastDisplay: typeof loadLastDisplay
    loadPairingRecord: typeof loadPairingRecord
    pairWithAgent: typeof pairWithAgent
    saveLastDisplay: typeof saveLastDisplay
  }>
}

/** Pairing-first landing screen for the viewer embedded in the agent. */
export class ConnectScreen {
  private root: HTMLElement
  private deps: ConnectDeps
  private connectBtn!: HTMLButtonElement

  constructor(root: HTMLElement, deps: ConnectDeps) {
    this.root = root
    this.deps = deps
  }

  render(autoConnect = false): Promise<void> {
    return this.renderAsync(autoConnect)
  }

  private async renderAsync(autoConnect: boolean): Promise<void> {
    this.root.innerHTML = ''
    const card = el('div', { class: 'connect-card' })
    card.append(
      el('div', { class: 'brand' }, [
        el('span', { class: 'dot' }),
        el('h1', { text: 'Distance Desktop' })
      ]),
      el('div', { class: 'subtitle', text: 'Pair once, then reconnect automatically.' })
    )

    const apiField = el('div', { class: 'field' }, [el('label', { text: 'Agent web address' })])
    const apiInput = el('input', {
      type: 'text',
      value: location.origin,
      spellcheck: 'false',
      placeholder: 'https://10.10.1.5:52022'
    }) as HTMLInputElement
    apiField.append(apiInput)
    card.append(apiField)

    const actions = el('div', { class: 'actions' })
    this.connectBtn = el('button', { class: 'btn primary', text: 'Connect' }) as HTMLButtonElement

    const apiBase = normalizeAPIBase(apiInput.value)
    const pair = this.pairing()
    const record = await pair.loadPairingRecord(apiBase)
    if (record) {
      card.append(
        el('div', { class: 'muted', text: `Paired as ${record.clientName} (${record.deviceId.slice(0, 12)}…)` }),
        el('div', { class: 'muted', text: 'Connect uses your stored device key and pairing session key.' })
      )
      this.connectBtn.textContent = autoConnect ? 'Reconnecting…' : 'Connect'
      this.connectBtn.disabled = autoConnect
      this.connectBtn.addEventListener('click', () => this.doConnect(apiInput.value, undefined, undefined))
      const forget = el('button', { class: 'btn ghost', text: 'Forget this browser' }) as HTMLButtonElement
      forget.addEventListener('click', async () => {
        await pair.deletePairing(normalizeAPIBase(apiInput.value))
        this.render()
      })
      actions.append(this.connectBtn, forget)
      card.append(actions)
      this.root.append(card)
      if (autoConnect) await this.doConnect(apiInput.value, undefined, undefined, true)
      return
    }

    const nameField = el('div', { class: 'field' }, [el('label', { text: 'Device name' })])
    const nameInput = el('input', { type: 'text', value: defaultDeviceName(), spellcheck: 'false' }) as HTMLInputElement
    nameField.append(nameInput)
    const codeField = el('div', { class: 'field' }, [el('label', { text: '6-digit pairing code' })])
    const codeInput = el('input', {
      type: 'text',
      inputmode: 'numeric',
      maxlength: '6',
      placeholder: 'shown by distance-agent pair',
      autocomplete: 'one-time-code'
    }) as HTMLInputElement
    codeField.append(codeInput)
    card.append(nameField, codeField)
    this.connectBtn.textContent = 'Pair and connect'
    this.connectBtn.addEventListener('click', () => this.doConnect(apiInput.value, codeInput.value.trim(), nameInput.value.trim()))
    actions.append(this.connectBtn)
    card.append(actions)
    this.root.append(card)
  }


  private pairing() {
    const override = this.deps.pairing ?? {}
    return {
      authenticate: override.authenticate ?? authenticate,
      deletePairing: override.deletePairing ?? deletePairing,
      loadLastDisplay: override.loadLastDisplay ?? loadLastDisplay,
      loadPairingRecord: override.loadPairingRecord ?? loadPairingRecord,
      pairWithAgent: override.pairWithAgent ?? pairWithAgent,
      saveLastDisplay: override.saveLastDisplay ?? saveLastDisplay
    }
  }

  private async doConnect(apiBaseRaw: string, code?: string, name?: string, auto = false, retriedAuth = false): Promise<void> {
    const apiBase = normalizeAPIBase(apiBaseRaw)
    if (!apiBase) {
      toast('Enter the agent web address', 'err')
      return
    }
    const pair = this.pairing()
    this.connectBtn.disabled = true
    const oldLabel = this.connectBtn.textContent || 'Connect'
    this.connectBtn.textContent = code ? 'Pairing…' : 'Authenticating…'
    try {
      if (code !== undefined) {
        await pair.pairWithAgent(apiBase, code, name || defaultDeviceName())
      }
      const auth = await pair.authenticate(apiBase)
      const u = new URL(apiBase)
      if (!auth.record.sessionKey) throw new Error('This pairing predates encrypted WebSocket transport. Forget this browser and pair again.')
      const payload: ConnectPayload = {
        host: u.hostname,
        port: auth.wtPort,
        fingerprint: auth.fingerprint,
        ticket: auth.ticket,
        deviceId: auth.record.deviceId,
        sessionKey: auth.record.sessionKey,
        label: auth.record.clientName,
        apiBase
      }
      const displays = await this.deps.connectAndList(payload)
      this.deps.onConnected?.(payload)
      if (auto) {
        const displayID = chooseReconnectDisplay(displays, await pair.loadLastDisplay(apiBase))
        if (displayID !== undefined) {
          this.deps.startStream(displayID, () => this.showDisplays(displays, payload, apiBase))
          return
        }
      }
      this.showDisplays(displays, payload, apiBase)
    } catch (e) {
      const err = e as Error & { status?: number }
      if (err.status === 401) {
        // A restored second tab can supersede this tab's outstanding auth
        // challenge. Retry once with a fresh challenge before treating the
        // pairing itself as revoked.
        if (code === undefined && !retriedAuth) {
          await this.doConnect(apiBaseRaw, code, name, auto, true)
          return
        }
        await pair.deletePairing(apiBase)
        toast('This device was unpaired. Pair again.', 'err')
        this.render()
        return
      }
      toast(`${code ? 'Pairing' : 'Connection'} failed: ${err.message}`, 'err')
      this.connectBtn.disabled = false
      this.connectBtn.textContent = code ? oldLabel : 'Connect'

    }
  }

  private showDisplays(displays: Display[], payload: ConnectPayload, apiBase: string): void {
    this.root.innerHTML = ''
    const card = el('div', { class: 'connect-card' })
    card.append(
      el('div', { class: 'brand' }, [el('span', { class: 'dot' }), el('h1', { text: 'Choose a display' })]),
      el('div', { class: 'subtitle', text: `${payload.host}:${payload.port}` })
    )
    if (!displays.length) {
      card.append(el('div', { class: 'muted', text: 'No displays reported by the agent yet.' }))
    }
    const grid = el('div', { class: 'displays' })
    for (const d of displays) {
      const tile = el('button', { class: 'display-tile' }, [
        el('div', { class: 'name', text: `Display ${d.id}` }),
        el('div', { class: 'res', text: `${d.width}×${d.height} @ ${d.refresh_rate || '?'}Hz` })
      ]) as HTMLButtonElement
      tile.addEventListener('click', () => {
        void this.pairing().saveLastDisplay(apiBase, d.id)
        this.deps.startStream(d.id)
      })
      grid.append(tile)
    }
    card.append(grid)
    this.root.append(card)
  }
}

function normalizeAPIBase(raw: string): string {
  const trimmed = raw.trim().replace(/\/$/, '')
  if (!trimmed) return ''
  return `https://${trimmed.replace(/^https?:\/\//, '')}`
}

function defaultDeviceName(): string {
  const platform = navigator.platform || 'browser'
  return `${platform} browser`
}
