import { useEffect, useState, type FormEvent } from 'react';
import { LoadingBlock, StatusBadge } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function RelayConfigPage() {
  const { api, overview, refreshData, setGlobalError, setGlobalNotice } = useAuth();

  const [relayEnv, setRelayEnv] = useState('Development');
  const [relayBackendUrl, setRelayBackendUrl] = useState('');
  const [relayHost, setRelayHost] = useState('');
  const [relayPort, setRelayPort] = useState(3478);
  const [relayTransport, setRelayTransport] = useState('udp');
  const [relayRealm, setRelayRealm] = useState('remotedesktop.local');
  const [relayOnly, setRelayOnly] = useState(false);
  const [stunUrlsText, setStunUrlsText] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!overview) return;
    setRelayEnv(overview.relayConfig.environment);
    setRelayBackendUrl(overview.relayConfig.backendBaseUrl);
    setRelayHost(overview.relayConfig.turnHost);
    setRelayPort(overview.relayConfig.turnPort);
    setRelayTransport(overview.relayConfig.turnTransport);
    setRelayRealm(overview.relayConfig.turnRealm);
    setRelayOnly(overview.relayConfig.relayOnly);
    setStunUrlsText((overview.relayConfig.stunUrls ?? []).join(', '));
  }, [overview]);

  if (!overview) {
    return <LoadingBlock message="Loading STUN / TURN settings..." />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setGlobalError(null);
    try {
      const parsedStunUrls = stunUrlsText
        .split(/[,;]/)
        .map(s => s.trim())
        .filter(Boolean);
      await api.updateRelaySettings({
        environment: relayEnv,
        backendBaseUrl: relayBackendUrl.trim(),
        turnHost: relayHost.trim(),
        turnPort: relayPort,
        turnTransport: relayTransport,
        turnRealm: relayRealm.trim(),
        relayOnly,
        stunUrls: parsedStunUrls
      });
      setGlobalNotice('STUN / TURN transport settings updated.');
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>STUN / TURN &amp; Transport Configuration</h2>
          <p>
            Configure public URLs, Coturn relay host, and direct-vs-relay transport policy. TURN shared secrets stay strictly server-side.
          </p>
        </div>
        <StatusBadge
          label={`TURN: ${overview.configValidation.turnStatus}`}
          tone={overview.configValidation.turnConfigured ? 'success' : 'warning'}
          dot
        />
      </div>

      <section className="lc-card">
        <form onSubmit={handleSubmit}>
          <div className="lc-grid-2">
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-env">
                Environment Profile
              </label>
              <select
                id="relay-env"
                className="lc-select"
                value={relayEnv}
                onChange={e => setRelayEnv(e.target.value)}
                disabled={saving}
              >
                <option value="Development">Development</option>
                <option value="Production">Production</option>
              </select>
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-base-url">
                Backend Public Base URL
              </label>
              <input
                id="relay-base-url"
                type="url"
                className="lc-input"
                value={relayBackendUrl}
                onChange={e => setRelayBackendUrl(e.target.value)}
                placeholder="https://connect.your-domain.example"
                disabled={saving}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-host">
                TURN Host
              </label>
              <input
                id="relay-host"
                type="text"
                className="lc-input"
                value={relayHost}
                onChange={e => setRelayHost(e.target.value)}
                placeholder="turn.your-domain.example"
                disabled={saving}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-port">
                TURN Port
              </label>
              <input
                id="relay-port"
                type="number"
                className="lc-input"
                min={1}
                max={65535}
                value={relayPort}
                onChange={e => setRelayPort(Number(e.target.value))}
                disabled={saving}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-transport">
                TURN Transport
              </label>
              <select
                id="relay-transport"
                className="lc-select"
                value={relayTransport}
                onChange={e => setRelayTransport(e.target.value)}
                disabled={saving}
              >
                <option value="udp">udp</option>
                <option value="tcp">tcp</option>
                <option value="tls">tls</option>
              </select>
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="relay-realm">
                TURN Realm
              </label>
              <input
                id="relay-realm"
                type="text"
                className="lc-input"
                value={relayRealm}
                onChange={e => setRelayRealm(e.target.value)}
                disabled={saving}
              />
            </div>
          </div>

          <div className="lc-field">
            <label className="lc-field-label" htmlFor="relay-stun">
              STUN URLs (comma-separated)
            </label>
            <input
              id="relay-stun"
              type="text"
              className="lc-input"
              value={stunUrlsText}
              onChange={e => setStunUrlsText(e.target.value)}
              placeholder="stun:turn.your-domain.example:3478"
              disabled={saving}
            />
          </div>

          <label className="lc-checkbox-row">
            <input
              type="checkbox"
              checked={relayOnly}
              onChange={e => setRelayOnly(e.target.checked)}
              disabled={saving}
            />
            <span>Force TURN Relay-Only (unchecked = Adaptive Direct WebRTC + automatic TURN fallback)</span>
          </label>

          <button type="submit" className="lc-btn lc-btn-primary" style={{ marginTop: 10 }} disabled={saving}>
            {saving && <span className="lc-spinner" />}
            Save STUN / TURN Settings
          </button>
        </form>
      </section>
    </div>
  );
}
