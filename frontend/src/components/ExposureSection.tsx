import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Globe, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';

interface CloudPolicies {
  aws?: { policy_document: Record<string, unknown> };
  azure?: { roles: string[] };
  gcp?: { roles: string[] };
}

interface RegisteredDomain {
  id: string;
  domain: string;
  txt_record_name: string;
  txt_record_value: string;
  verified: boolean;
  approved_for_scan: boolean;
  kill_switch_active?: boolean;
}

export function ExposureSection() {
  const { apiClient, user } = useAuth();
  const canManage = user?.role === 'admin' || Boolean(user?.is_platform_admin);

  const [policies, setPolicies] = useState<CloudPolicies | null>(null);
  const [domainInput, setDomainInput] = useState('');
  const [txtInput, setTxtInput] = useState('');
  const [approveOnVerify, setApproveOnVerify] = useState(false);
  const [domains, setDomains] = useState<RegisteredDomain[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    try {
      const data = await apiClient.requestJson<CloudPolicies>('/api/v1/exposure/cloud-policies');
      setPolicies(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  }, [apiClient]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.requestJson<RegisteredDomain>('/api/v1/exposure/domains', {
        method: 'POST',
        body: JSON.stringify({ domain: domainInput.trim() }),
      });
      setDomains((prev) => [res, ...prev]);
      setDomainInput('');
      setNotice(`TXT challenge generated for ${res.domain}. Add it to DNS before verifying.`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleVerify = async (dom: RegisteredDomain) => {
    setError(null);
    setNotice(null);
    try {
      const values = txtInput.trim() ? [txtInput.trim()] : [dom.txt_record_value];
      const res = await apiClient.requestJson<{
        id: string;
        verified: boolean;
        approved_for_scan: boolean;
      }>(`/api/v1/exposure/domains/${encodeURIComponent(dom.id)}/verify`, {
        method: 'POST',
        body: JSON.stringify({
          dns_txt_values: values,
          approve_for_scan: approveOnVerify,
        }),
      });
      setDomains((prev) =>
        prev.map((d) =>
          d.id === dom.id
            ? { ...d, verified: res.verified, approved_for_scan: res.approved_for_scan }
            : d,
        ),
      );
      setNotice(`Domain ${dom.domain} verified.`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleToggleKillSwitch = async (dom: RegisteredDomain) => {
    const nextActive = !dom.kill_switch_active;
    setError(null);
    setNotice(null);
    try {
      await apiClient.requestJson<{ id: string; kill_switch_active: boolean }>(
        `/api/v1/exposure/domains/${encodeURIComponent(dom.id)}/kill-switch`,
        {
          method: 'POST',
          body: JSON.stringify({ active: nextActive }),
        },
      );
      setDomains((prev) =>
        prev.map((d) => (d.id === dom.id ? { ...d, kill_switch_active: nextActive } : d)),
      );
      setNotice(
        nextActive
          ? `Kill switch ENABLED for ${dom.domain} — external scanning blocked.`
          : `Kill switch disabled for ${dom.domain}.`,
      );
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
          <Globe className="h-5 w-5 text-slate-700" aria-hidden="true" />
          <span>Exposure Discovery (Cloud &amp; External Attack Surface)</span>
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Read-only cloud posture policies plus DNS-TXT-verified external domains with explicit
          approval and an immediate kill switch.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {notice}
        </div>
      )}

      {canManage && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5">
          <h2 className="text-sm font-semibold text-slate-900">
            Verify External Domain Ownership
          </h2>
          <form onSubmit={(e) => void handleRegister(e)} className="flex flex-wrap gap-2">
            <input
              type="text"
              value={domainInput}
              onChange={(e) => {
                setDomainInput(e.target.value);
              }}
              placeholder="example.com"
              className="min-w-56 flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs font-mono"
              required
            />
            <button
              type="submit"
              className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              Generate TXT Challenge
            </button>
          </form>

          {domains.length > 0 && (
            <div className="space-y-3 pt-2">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <input
                  type="text"
                  value={txtInput}
                  onChange={(e) => {
                    setTxtInput(e.target.value);
                  }}
                  placeholder="Optional TXT value override for verification"
                  className="min-w-64 flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                />
                <label className="inline-flex items-center gap-1.5 text-slate-700">
                  <input
                    type="checkbox"
                    checked={approveOnVerify}
                    onChange={(e) => {
                      setApproveOnVerify(e.target.checked);
                    }}
                  />
                  <span>Explicitly approve for scanning on verify</span>
                </label>
              </div>
              {domains.map((dom) => (
                <div
                  key={dom.id}
                  className="space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900">{dom.domain}</span>
                    <div className="flex items-center gap-2">
                      {dom.verified ? (
                        <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold">
                          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                          Verified
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void handleVerify(dom)}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-800 hover:bg-slate-100"
                        >
                          Verify TXT
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleToggleKillSwitch(dom)}
                        className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium ${
                          dom.kill_switch_active
                            ? 'bg-red-700 text-white hover:bg-red-800'
                            : 'border border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100'
                        }`}
                      >
                        {dom.kill_switch_active ? (
                          <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        <span>{dom.kill_switch_active ? 'Kill Switch ON' : 'Kill Switch'}</span>
                      </button>
                    </div>
                  </div>
                  <p className="font-mono text-[11px] text-slate-600">
                    Record: {dom.txt_record_name} TXT &quot;{dom.txt_record_value}&quot;
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-5">
        <h2 className="text-sm font-semibold text-slate-900">
          Least-Privilege Read-Only Cloud Policies
        </h2>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 text-xs">
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <p className="font-semibold text-slate-900">Azure</p>
            <p className="mt-1 font-mono text-slate-700">
              {(policies?.azure?.roles ?? []).join(', ') || 'Loading...'}
            </p>
          </div>
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <p className="font-semibold text-slate-900">GCP</p>
            <p className="mt-1 font-mono text-slate-700">
              {(policies?.gcp?.roles ?? []).join(', ') || 'Loading...'}
            </p>
          </div>
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <p className="font-semibold text-slate-900">AWS IAM Read-Only Policy</p>
            <pre className="mt-1 max-h-40 overflow-auto font-mono text-[10px] text-slate-700">
              {policies?.aws ? JSON.stringify(policies.aws.policy_document, null, 2) : 'Loading...'}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
}
