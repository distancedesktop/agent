import type { Display, ConnectPayload } from '../types'
import { el, toast } from '../util'
import { authenticate, deletePairing, loadPairingRecord, pairWithAgent } from '../pairing'

export interface ConnectDeps {
  /** Connect + fetch the display list. Resolves with displays or rejects. */
  connectAndList: (payload: ConnectPayload) => Promise<Display[]>
  /** Begin streaming a chosen display. */
  startStream: (displayId: number) => void
  /** Called once a connection succeeds. */
  onConnected?: (payload: ConnectPayload) => void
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

  render(): void {
    void this.renderAsync()
  }

  private async renderAsync(): Promise<void> {
    this.root.innerHTML = ''
    const card = el('div', { class: 'connect-card' })
    card.append(
      el('div', { class: 'brand' }, [
        el('span', { class: 'dot' }),
        el('h1', { text: 'Distance Desktop' })
      ]),
      el('div', { class: 'subtitle', text: 'Pair once, then reconnect without certificates or viewer tokens.' })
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
    const record = await loadPairingRecord(apiBase)
    if (record) {
      card.append(
        el('div', { class: 'muted', text: `Paired as ${record.clientName} (${record.deviceId.slice(0, 12)}…)` }),
        el('div', { class: 'muted', text: 'Connect uses your stored device key and a one-time ticket.' })
      )
      this.connectBtn.textContent = 'Connect'
      this.connectBtn.addEventListener('click', () => this.doConnect(apiInput.value, undefined, undefined))
      const forget = el('button', { class: 'btn ghost', text: 'Forget this browser' }) as HTMLButtonElement
      forget.addEventListener('click', async () => {
        await deletePairing(normalizeAPIBase(apiInput.value))
        this.render()
      })
      actions.append(this.connectBtn, forget)
      card.append(actions)
      this.root.append(card)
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

  private async doConnect(apiBaseRaw: string, code?: string, name?: string): Promise<void> {
    const apiBase = normalizeAPIBase(apiBaseRaw)
    if (!apiBase) {
      toast('Enter the agent web address', 'err')
      return
    }
    this.connectBtn.disabled = true
    const oldLabel = this.connectBtn.textContent || 'Connect'
    this.connectBtn.textContent = code ? 'Pairing…' : 'Authenticating…'
    try {
      if (code !== undefined) {
        await pairWithAgent(apiBase, code, name || defaultDeviceName())
      }
      const auth = await authenticate(apiBase)
      const u = new URL(apiBase)
      const payload: ConnectPayload = {
        host: u.hostname,
        port: auth.wtPort,
        fingerprint: auth.fingerprint,
        ticket: auth.ticket,
        label: auth.record.clientName
      }
      const displays = await this.deps.connectAndList(payload)
      this.deps.onConnected?.(payload)
      this.showDisplays(displays, payload)
    } catch (e) {
      const err = e as Error & { status?: number }
      if (err.status === 401) {
        await deletePairing(apiBase)
        toast('This device was unpaired. Pair again.', 'err')
        this.render()
        return
      }
      toast(`${code ? 'Pairing' : 'Connection'} failed: ${err.message}`, 'err')
      this.connectBtn.disabled = false
      this.connectBtn.textContent = oldLabel
    }
  }

  private showDisplays(displays: Display[], payload: ConnectPayload): void {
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
      tile.addEventListener('click', () => this.deps.startStream(d.id))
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
