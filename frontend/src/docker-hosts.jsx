import { useState } from 'preact/hooks';
import { InventoryPicker } from './inventory-picker.jsx';

const path = '/settings/docker-hosts';

export function DockerHosts({ data: { rows, editing }, csrf }) {
    const [repository, setRepository] = useState(editing?.repository ?? null);
    return <>
        <section class="panel">
            <header><h2>{editing ? 'Edit Docker host' : 'Add Docker host'}</h2></header>
            <form method="post" action={path} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.docker}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>Docker context<input name="context" maxLength={120} defaultValue={editing?.context}
                    placeholder="Worker’s current context"/></label>
                <label>Container label filter<input name="target" maxLength={512} defaultValue={editing?.target}
                    placeholder="label or label=value"/></label>
                <InventoryPicker url="/api/settings/inventory-picker" scope="repository" name="repository"
                    label="Source repository" selected={repository} onSelect={setRepository} optional/>
                <div class="actions">
                    <button class="button" name="action" value="save" disabled={editing?.busy}>Save and discover</button>
                    {editing && <a href={path}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved Docker hosts</h2><a href="/app/queue#inventory-jobs">Inventory jobs</a></header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.name}</strong><small>{row.context || 'Worker’s current context'}{row.target && ` · ${row.target}`}</small>
                    {row.status && <small>{row.status}{row.result && ` · ${row.result}`}</small>}</span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View inventory</a>}
                    <a href={path + '?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    <form method="post" action={path}>
                        <input type="hidden" name="_token" value={csrf.docker}/>
                        <input type="hidden" name="id" value={row.id}/>
                        <button class="button secondary" name="action" value="discover" disabled={row.busy}>Discover</button>
                        <button class="button secondary" name="action" value="remove" disabled={row.busy}>Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No Docker hosts configured.</p>}
        </section>
    </>;
}
