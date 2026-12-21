import { useState } from 'preact/hooks';
import { api, useResource } from './api.js';
import { remediationStatus } from './evidence-labels.jsx';

const endpoint = '/api/fleet/campaigns';
const modes = { dependency: 'Dependency update', gitops: 'Grouped GitOps pull request', rollout: 'Docker rollout' };
const timestamp = seconds => new Date(seconds * 1000).toLocaleString();

function PackageScope({ options, value, change }) {
    const packages = [...new Set([value.package, ...options.packages.map(p => p.package)].filter(Boolean))].sort();
    const matches = new Map(options.packages.filter(p => p.package === value.package).map(p => [p.id, p.name + (p.scope ? ' / ' + p.scope : '')]));
    for (const id of value.repositories) if (!matches.has(id)) matches.set(id, id + ' · no active fix');
    return <>
        <label>Package
            <select value={value.package} onChange={e => change({ package: e.currentTarget.value, repositories: [] })}>
                <option value="">Select a package</option>
                {packages.map(name => <option key={name}>{name}</option>)}
            </select>
        </label>
        {matches.size > 0 && <fieldset class="namespace-suggestions">
            <legend>Repositories · {value.repositories.length} selected</legend>
            <div class="actions">
                <button class="button secondary" type="button" onClick={() => change({ repositories: [...matches.keys()].slice(0, 100) })}>Select up to 100</button>
                <button class="button secondary" type="button" onClick={() => change({ repositories: [] })}>Clear selection</button>
            </div>
            {[...matches].map(([id, name]) => <div key={id}><label class="check-filter anywhere">
                <input type="checkbox" checked={value.repositories.includes(id)}
                    onChange={e => change({ repositories: e.currentTarget.checked ? [...value.repositories, id] : value.repositories.filter(v => v !== id) })}/>
                {name}
            </label></div>)}
        </fieldset>}
    </>;
}

function Policy({ data, submit, busy }) {
    const [value, set] = useState(data.settings);
    const change = fields => set(old => ({ ...old, ...fields }));
    function number(key, label, min, max) {
        return <label>{label}<input required type="number" min={min} max={max} value={value[key]}
            onInput={e => change({ [key]: Number(e.currentTarget.value) })}/></label>;
    }
    return <form class="settings-content" onSubmit={e => { e.preventDefault(); submit({ action: 'settings', review: data.settings_review, settings: { ...value, groups: value.groups.map(g => ({ ...g, namespaces: g.namespaces.map(n => n.trim()).filter(Boolean) })) } }); }}>
        <h3>Recurring preparation</h3>
        <p>Prepare new fixes in the selected repositories. Approval, publication and rollout stay separate.</p>
        <div class="settings-form">
            <label class="check-filter"><input type="checkbox" checked={value.enabled} onChange={e => change({ enabled: e.currentTarget.checked })}/> Enable recurring preparation</label>
            {number('interval_hours', 'Interval in hours', 1, 720)}
            <PackageScope options={data.options} value={value} change={change}/>
            <label>Go worker image (optional)<input placeholder="Use the default worker image" value={value.go_image}
                onInput={e => change({ go_image: e.currentTarget.value.trim() })}/></label>
        </div>
        <p>The Go image needs a compatible toolchain on each selected worker. Dependency downloads use the configured resolver network.</p>
        {data.next > 0 && <p>Next preparation check · {timestamp(data.next)}</p>}
        <h3>GitOps approval groups</h3>
        <p>Each namespace is separate by default. Group namespaces only when their changes can share a pull request and approval process. Cluster, branch, revision and repository must still match.</p>
        {value.groups.map((group, index) => {
            const update = fields => change({ groups: value.groups.map((g, i) => i === index ? { ...g, ...fields } : g) });
            return <fieldset key={index} class="settings-form">
                <legend>Group {index + 1}</legend>
                <label>Name<input required value={group.name} onInput={e => update({ name: e.currentTarget.value })}/></label>
                <label>Deployment repository<select required value={group.repository} onChange={e => update({ repository: e.currentTarget.value })}>
                    <option value="">Select a repository</option>
                    {data.options.infrastructure.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select></label>
                <label>Cluster context<input required value={group.context} onInput={e => update({ context: e.currentTarget.value })}/></label>
                <label>Namespaces, one per line<textarea required value={group.namespaces.join('\n')} onInput={e => update({ namespaces: e.currentTarget.value.split('\n') })}/></label>
                <button class="button secondary" type="button" onClick={() => change({ groups: value.groups.filter((_, i) => i !== index) })}>Remove group</button>
            </fieldset>;
        })}
        <p><button class="button secondary" type="button" onClick={() => change({ groups: [...value.groups, { name: '', context: '', repository: '', namespaces: [] }] })}>Add namespace group</button></p>
        <h3>New Docker rollout campaigns</h3>
        <p>Canaries must be healthy. Later batches can proceed after all targets finish within the total failure limit. Use zero canaries to begin with a regular batch.</p>
        <div class="settings-form">
            {number('canaries', 'Canaries', 0, 100)}
            {number('batch_size', 'Targets per batch', 1, 100)}
            {number('max_failures', 'Allowed failures across batches', 0, Math.max(0, value.batch_size - 1))}
            <button disabled={busy} class="button">Save fleet policy</button>
        </div>
    </form>;
}

function TargetScope({ options, value, change }) {
    const docker = value.mode === 'rollout';
    const [scope, setScope] = useState('');
    const available = options.targets.filter(t => (t.strategy === 'iac-image') !== docker);
    const groups = new Map(available.map(t => [t.approval_scope, [t.name, t.context, t.group, t.branch, t.revision?.slice(0, 8)].filter(Boolean).join(' · ')]));
    const rows = docker || !scope ? available : available.filter(t => t.approval_scope === scope);
    const set = targets => change({ targets });
    const update = (id, fields) => set(value.targets.map(t => t.change === id ? { ...t, ...fields } : t));
    if (!available.length) return <p class="settings-action-fields">{docker ? 'Stage an approved, scanned Docker replacement to select it here.' : 'Approve verified image pin changes to group them here.'}</p>;
    return <fieldset class="namespace-suggestions">
        <legend>{docker ? 'Select targets in rollout order, starting with canaries' : 'Select distinct files in one repository, branch, revision, cluster and namespace approval group'}</legend>
        {!docker && <>
            <label>Approval group<select value={scope} onChange={event => { setScope(event.currentTarget.value); set([]); }}>
                <option value="">All groups</option>
                {[...groups].map(([key, name]) => <option key={key} value={key}>{name}</option>)}
            </select></label>
            <div class="actions">
                <button class="button secondary" type="button" disabled={!scope || !rows.length || rows.length > 100} onClick={() => set(rows.map(t => ({ change: t.id })))}>Select entire group</button>
                <button class="button secondary" type="button" onClick={() => set([])}>Clear selection</button>
            </div>
        </>}
        {rows.map(t => {
            const selected = value.targets.find(item => item.change === t.id);
            return <div key={t.id}>
                <label class="check-filter anywhere">
                    <input type="checkbox" checked={Boolean(selected)} onChange={e => set(e.currentTarget.checked ?
                        [...value.targets, { change: t.id }] : value.targets.filter(item => item.change !== t.id))}/>
                    {selected && docker && (value.targets.indexOf(selected) + 1) + '. '}
                    {[t.name, t.namespace, t.deployment, t.file, t.id].filter(Boolean).join(' · ')}
                </label>
                {docker && selected && <div class="settings-form">
                    <label>Docker host<select required value={selected.connection || ''} onChange={e => update(t.id, { connection: e.currentTarget.value })}>
                        <option value="">Select an assigned host</option>
                        {Object.entries(options.hosts).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
                    </select></label>
                    {['previous', 'replacement'].map(key => <label key={key}>{key === 'previous' ? 'Current' : 'Replacement'} container
                        <input required value={selected[key] || ''} onInput={e => update(t.id, { [key]: e.currentTarget.value })}/>
                    </label>)}
                </div>}
            </div>;
        })}
    </fieldset>;
}

function Members({ campaign }) {
    return <div class="table-wrap"><table>
        <thead><tr><th>Scope</th><th>Reviewed change</th><th>Progress</th><th>Runtime evidence</th></tr></thead>
        <tbody>{campaign.members.map((m, index) => <tr key={m.change || m.finding}>
            <td class="anywhere">{m.name}{m.scope && ' / ' + m.scope}
                <div>{[m.plan?.context, m.plan?.namespace, m.plan?.deployment, m.host].filter(Boolean).join(' / ')}</div>
                {m.target && <div>{index < campaign.canaries ? 'Canary' : 'Batch ' + (1 + Math.floor((index - campaign.canaries) / campaign.batch_size))}</div>}
            </td>
            <td class="anywhere">
                {m.plan?.package && <>{m.plan.package} · {m.plan.installed} → {m.plan.fixed}<div>{m.plan.advisories.join(', ')}</div></>}
                {m.plan?.file && <>{m.group && m.group + " · "}{m.branch} · {m.plan.file}<div>{m.plan.fixed}</div></>}
                {m.target && <>{m.target.previous} → {m.target.replacement}<div>{m.image}</div></>}
                {m.change && <a href={'/remediations/' + m.change}>{m.change}</a>}
            </td>
            <td>{m.status ? remediationStatus(m.status) : 'Planned'}
                {m.schedule && <div>{m.schedule}</div>}
                {m.target_failed && <div>Target check failed</div>}
                {m.independent?.passed && <div>Independent checks passed</div>}
                {m.checks && <details><summary>Checks</summary>{Object.entries(m.checks).map(([label, check]) =>
                    <p key={label}>{label} · {check.passed ? 'Passed' : 'Failed'}</p>)}</details>}
                {m.approval?.actor && <div>Approved by {m.approval.actor}</div>}
                {m.rollback_job && <div>Rollback job {m.rollback_job}</div>}
            </td>
            <td class="anywhere">{m.verified ? 'Verified' : 'Unverified'}
                {m.runtime && <div>{m.runtime.at} · {m.runtime.health || (m.runtime.ready + '/' + m.runtime.expected + ' ready')}<div>{m.runtime.image}</div></div>}
            </td>
        </tr>)}</tbody>
    </table></div>;
}

function Planner({ data, busy, submit }) {
    const [value, set] = useState({ mode: 'dependency', repositories: [], package: '', targets: [] });
    const [plan, setPlan] = useState();
    const change = fields => { setPlan(null); set(old => ({ ...old, ...fields })); };
    async function handle(event) {
        event.preventDefault();
        if (plan) {
            if (await submit({ ...value, action: 'create', review: plan.review })) change({ repositories: [], targets: [] });
        } else setPlan(await submit({ ...value, action: 'preview' }));
    }
    return <details class="settings-content">
        <summary>New campaign</summary>
        <form onSubmit={handle}>
            <fieldset disabled={busy} class="settings-form settings-action-fields">
                <label>Workflow<select value={value.mode} onChange={e => change({ mode: e.currentTarget.value, targets: [], repositories: [] })}>
                    {Object.entries(modes).map(([mode, label]) => <option key={mode} value={mode}>{label}</option>)}
                </select></label>
                {value.mode === 'dependency' ? <PackageScope options={data.options} value={value} change={change}/> :
                    <TargetScope key={value.mode} options={data.options} value={value} change={change}/>}
                {plan && <div class="settings-action-fields">
                    <p>{plan.members.length} shared {plan.members.length === 1 ? 'change' : 'changes'}. {plan.mode === 'dependency' ? 'Matching work will be reused. New patches enter the worker queue.' : 'Creating this campaign does not publish or deploy anything.'}</p>
                    <Members campaign={plan}/>
                </div>}
                <button class="button" disabled={busy || !(value.mode === 'dependency' ? value.repositories : value.targets).length}>
                    {plan ? 'Create campaign' : 'Review campaign'}
                </button>
            </fieldset>
        </form>
    </details>;
}

function Campaign({ campaign: c, data, submit, busy }) {
    const [connection, select] = useState('');
    const [confirm, ask] = useState(false);
    const action = action => submit({ action, id: c.id, review: c.review, connection });
    const failed = c.members.filter(m => m.status === 'failed').length;
    const exported = 'data:application/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(c, null, 2));
    return <details class="settings-content">
        <summary class="anywhere">{c.members[0].plan?.package || modes[c.mode]} · {c.members.length} {c.members.length === 1 ? 'change' : 'changes'} · {c.verified} verified{failed > 0 && ' · ' + failed + ' failed'} · {timestamp(c.created)}</summary>
        <p class="anywhere">{c.id} · Created by {c.actor} · <a download={'campaign-' + c.id + '.json'} href={exported}>Download audit record</a> · <a href={'/settings/audit?kind=fleet_campaign&target=' + c.id}>View operational audit</a></p>
        {c.mode === 'rollout' && <p>{c.canaries} canaries · {c.batch_size} per batch · {c.max_failures} allowed failures · {c.dispatched} dispatched</p>}
        <Members campaign={c}/>
        {c.publication_task && <p>Publication job {c.publication_task.id} · {c.publication_task.failure || 'Queued or running'}</p>}
        {c.publication && <p><a href={c.publication.url}>Open grouped pull request</a> · {c.publication.head}</p>}
        {data.admin && <div class="actions">
            {c.mode === 'dependency' && failed > 0 && <button class="button" disabled={busy} onClick={() => action('retry')}>Retry failed preparations</button>}
            {c.mode === 'gitops' && !c.publication && (!c.publication_task || c.publication_task.failure) && <>
                <label>Repository connection <select value={connection} onChange={e => select(e.currentTarget.value)}>
                    <option value="">Choose verified source</option>
                    {data.options.connections.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select></label>
                <button class="button" disabled={busy || !connection} onClick={() => action('publish')}>Publish grouped pull request</button>
            </>}
            {c.mode === 'rollout' && c.members.some(m => m.target_failed) && <button class="button secondary" disabled={busy} onClick={() => action('retry_targets')}>Retry failed target checks</button>}
            {c.mode === 'rollout' && c.dispatched < c.members.length &&
                <button class="button" disabled={busy} onClick={() => action('advance')}>{!c.dispatched && c.canaries ? 'Start canaries' : 'Start next batch'}</button>}
            {c.mode === 'rollout' && c.members.some(m => m.verified) &&
                <button class="button secondary" disabled={busy} onClick={() => { if (confirm) action('rollback'); ask(!confirm); }}>
                    {confirm ? 'Confirm rollback of deployed targets' : 'Roll back deployed targets'}
                </button>}
        </div>}
        <details><summary>Campaign history</summary>
            {c.history.map(h => <p class="anywhere">{timestamp(h.at)} · {h.actor} · {h.action} · {h.changes.join(', ')}</p>)}
        </details>
    </details>;
}

export function Campaigns({ settings = false }) {
    const [page, setPage] = useState(1);
    const { data, error, reload } = useResource(endpoint + '?page=' + page, { keepPreviousData: true });
    const [busy, setBusy] = useState(false);
    const [message, show] = useState(null);
    async function submit(request) {
        setBusy(true);
        show(null);
        try {
            const result = await api(endpoint, { method: 'POST', body: { ...request, _token: data.token } });
            if (request.action !== 'preview') {
                show({ text: settings ? 'Fleet policy saved.' : 'Recorded in campaign ' + result.id + '.' });
                if (request.action === 'create' && page > 1) setPage(1);
                else reload();
            }
            return result;
        } catch (e) { show({ error: e.message }); }
        finally { setBusy(false); }
    }
    if (data?.restricted || settings && data && !data.admin) return null;
    return <section class="panel" id={settings ? 'fleet-policy' : 'campaigns'} tabIndex={-1}>
        <header><h2>{settings ? 'Fleet policy' : 'Campaigns'}</h2><div class="actions">
            {!settings && data?.admin && <a href="/settings/policy#fleet-policy">Fleet policy</a>}
            {!settings && <button class="button secondary" type="button" onClick={reload}>Refresh campaigns</button>}
        </div></header>
        {(message || error) && <div class="settings-content">
            {error || message?.error ? <div role="alert" class="notice">{error || message.error}</div> : <div role="status">{message.text}</div>}
        </div>}
        {data && (settings ? <Policy {...{ data, submit, busy }}/> : <>
            {data.admin && <Planner {...{ data, submit, busy }}/>}
            {data.campaigns.map(c => <Campaign key={c.id} campaign={c} {...{ data, submit, busy }}/>)}
            {(page > 1 || data.has_more) && <div class="settings-content actions">
                {page > 1 && <button class="button secondary" onClick={() => setPage(page - 1)}>Newer campaigns</button>}
                {data.has_more && <button class="button secondary" onClick={() => setPage(page + 1)}>Older campaigns</button>}
            </div>}
        </>)}
    </section>;
}
