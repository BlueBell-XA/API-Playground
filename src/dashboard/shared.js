const root = '/manage'
async function request(path, method = 'GET', data, options = {}) {
    const headers = { 'x-playground-action': '1', ...options }
    const raw = data instanceof Blob
    if (data !== undefined && !raw) headers['content-type'] = 'application/json'
    const reply = await fetch(root + path, {
        method, headers, credentials: 'same-origin',
        body: data === undefined || raw ? data : JSON.stringify(data)
    })
    const value = await reply.json()
    if (!reply.ok) throw new Error(value.error || 'Request failed')
    return value
}
const pretty = value => JSON.stringify(value, null, 2)
const number = value => new Intl.NumberFormat('en-AU').format(value ?? 0)
const utc = value => value ? new Date(value).toISOString().slice(0, 19).replace('T', ' ') : '—'
const methods = ['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS']
const pg = {
    data: () => ({ notice: '', error: '', busy: false, polling: false, timer: null }),
    methods: {
        request, pretty, number, utc,
        async act(operation, message) {
            if (this.busy) return
            this.busy = true
            this.notice = this.error = ''
            try { await operation(); this.notice = message || '' }
            catch (error) { this.error = error.message }
            finally { this.busy = false }
        },
        async poll() {
            if (this.polling || this.busy || document.hidden) return
            this.polling = true
            try { await this.load() }
            catch (error) { this.error = error.message }
            finally { this.polling = false }
        },
        async copy(text) {
            if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text)
            const field = document.createElement('textarea')
            field.value = text
            document.body.appendChild(field)
            field.select()
            const copied = document.execCommand('copy')
            field.remove()
            if (!copied) throw new Error('Copy unavailable in this browser context')
        },
        saveJSON(name, data) {
            const url = URL.createObjectURL(new Blob([pretty(data)], { type: 'application/json' }))
            const link = document.createElement('a')
            link.href = url
            link.download = name
            link.click()
            setTimeout(() => URL.revokeObjectURL(url), 1000)
        }
    },
    mounted() {
        this.poll()
        if (this.live) this.timer = setInterval(() => this.poll(), 2000)
    },
    unmounted() { clearInterval(this.timer) }
}
