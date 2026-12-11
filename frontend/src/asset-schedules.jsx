import { useState } from 'preact/hooks';
import { InventoryPicker } from './inventory-picker.jsx';
import { schedulerRunStatuses } from './evidence-labels.jsx';

export function AssetSchedules({ data, csrf }) {
    const [asset, setAsset] = useState(data.selected);
    const action = '/settings/scanning';
    const { due_count: due, latest } = data.scheduler ?? {};
    const runStatus = schedulerRunStatuses[latest?.status];
    const recordedAt = latest?.finished_at ?? latest?.started_at;
    const runTime = Number.isFinite(recordedAt) ? new Date(recordedAt * 1000) : null;
    const hasRunTime = runTime && Number.isFinite(runTime.getTime());
    return <>
        <section class="panel" id="scan-scheduler" tabIndex={-1}>
            <header><h2>Scan scheduler</h2><a href="/settings/connections#scanner">Configure the scanner and worker</a></header>
            <div class="settings-content">
                <p>{runStatus ? <>Last scheduler run {runStatus}{hasRunTime && <> · <time dateTime={runTime.toISOString()}>{runTime.toLocaleString()}</time></>}</>
                    : 'No scheduler run has been recorded.'}</p>
                {Number.isInteger(due) && <p>{due === 1 ? '1 asset scan is ready to queue.' : `${due} asset scans are ready to queue.`}</p>}
                {runStatus === 'failed' && <p><a href="/app/queue?worker_transport=jobs#workers">Inspect inventory workers</a></p>}
                <form method="post" action={action} class="actions">
                    <input type="hidden" name="_token" value={csrf.schedule}/>
                    <button class="button secondary" name="action" value="dispatch">Queue due scans</button>
                </form>
                {data.dispatched != null && <p role="status">{data.dispatched === 0 ? 'No scans are due.'
                    : data.dispatched === 1 ? 'Queued 1 due scan.' : `Queued ${data.dispatched} due scans.`}</p>}
            </div>
        </section>
        <section class="panel" id="recurring-scans">
            <header><h2>Schedule an asset scan</h2></header>
            <form method="post" action={action} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.schedule}/>
                <InventoryPicker url="/api/settings/inventory-picker" scope="scan" name="asset" label="Image or repository"
                    selected={asset} onSelect={setAsset}/>
                <label>Interval in minutes<input key={asset?.id ?? ''} name="minutes" type="number" min={5} max={43200}
                    required defaultValue={asset?.id === data.selected?.id ? data.selected?.minutes ?? 60 : 60}/></label>
                <div class="actions">
                    <button name="action" value="save" class="button" disabled={!asset}>Save scan schedule</button>
                    {data.selected?.adoptable && asset?.id === data.selected.id && <button name="action" value="adopt"
                        class="button secondary" formNoValidate>Adopt saved schedule</button>}
                </div>
            </form>
        </section>
        <section class="panel" id="saved-scan-schedules">
            <header><h2>Saved asset scan schedules</h2>{data.queue_available !== false && <a href="/app/queue#scheduled-scans">Scheduled scans in Queue</a>}</header>
            {data.rows.map(row => <div key={row.id} class="asset-row">
                <span><a href={'/assets/' + encodeURIComponent(row.id)}>{row.name}</a>
                    <small>Every {row.minutes} minutes · {(row.active || row.lease > data.now) ? 'Running or queued'
                        : !row.native || !['image', 'repository'].includes(row.kind) ? 'Inactive'
                        : row.next <= data.now ? 'Due' : new Date(row.next * 1000).toLocaleString()}</small>
                    {row.failure && <small>{row.failure}</small>}
                </span>
                <div class="actions">
                    <a href={action + '?asset=' + encodeURIComponent(row.id)}>Edit schedule</a>
                    {!row.native && !row.active && row.lease <= data.now && ['image', 'repository'].includes(row.kind) && <form method="post" action={action}>
                        <input type="hidden" name="_token" value={csrf.schedule}/>
                        <input type="hidden" name="asset" value={row.id}/>
                        <button class="button secondary" name="action" value="adopt">Adopt schedule</button>
                    </form>}
                    {row.native && <a href={'/settings/audit?' + new URLSearchParams({ kind: 'scheduled_asset_scan', target: row.id })}>
                        Scan audit history
                    </a>}
                    {row.native && !row.active && row.lease <= data.now && <form method="post" action={action}>
                        <input type="hidden" name="_token" value={csrf.schedule}/>
                        <input type="hidden" name="asset" value={row.id}/>
                        {row.outcome === 'failed' && <button class="button secondary" name="action" value="retry">Retry</button>}
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>}
                </div>
            </div>)}
            {data.rows.length === 0 && <p class="empty">No saved schedules on this page.</p>}
            {(data.page > 1 || data.next) && <nav class="actions settings-content" aria-label="Scan schedules pages">
                {data.page > 1 && <a href={action + '?page=' + (data.page - 1) + '#saved-scan-schedules'}>Previous</a>}
                {data.next && <a href={action + '?page=' + (data.page + 1) + '#saved-scan-schedules'}>Next</a>}
            </nav>}
        </section>
    </>;
}
