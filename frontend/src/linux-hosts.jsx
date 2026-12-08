import { useState } from 'preact/hooks';
import { api } from './api.js';
import { Credential } from './settings.jsx';

const path = '/settings/linux-hosts';

export function LinuxHosts({ data, csrf }) {
    const { rows, editing, import: imported, package_updates_available, delivery_available } = data;
    const [port, setPort] = useState(String(editing?.port ?? ''));
    const [upload, setUpload] = useState({});
    async function importInventory(event) {
        event.preventDefault();
        const body = new FormData(event.currentTarget);
        setUpload({ pending: true });
        try {
            const result = await api('/api/settings/linux-hosts/ansible-inventory', {
                method: 'POST', csrf: csrf.ansible_inventory, body, preserveDraft: true,
            });
            const query = new URLSearchParams({ added: result.added, existing: result.existing, skipped: result.skipped });
            window.location.assign(path + '?' + query + '#ansible-inventory');
        } catch (error) {
            setUpload({ error: error.message });
        }
    }

    return <>
        <section class="panel">
            <header><h2>{editing ? 'Edit Linux host' : 'Add Linux host'}</h2></header>
            <form method="post" action={path} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.host}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>SSH destination<input name="target" required maxLength={318} placeholder="user@host" defaultValue={editing?.target}/></label>
                <label>SSH port<input type="number" name="port" min="1" max="65535" value={port} onInput={event => setPort(event.currentTarget.value)}
                    placeholder="Credential port or 22"/></label>
                <Credential data={data} csrf={csrf} name="credential" label="Managed SSH credential reference"
                    value={editing?.credential} kind="ssh" testTarget={port} testToken={csrf['manager-test']} required/>
                <label>Ubuntu and Debian scan interval in minutes<input type="number" name="interval" min="0" max="43200"
                    defaultValue={editing?.interval ?? 0}/><small>Use 0 for manual scans.</small></label>
                {package_updates_available && <label class="check-filter"><input type="checkbox" name="package_updates" value="1"
                    defaultChecked={editing?.package_updates}/> Enable approved APT package updates</label>}
                <label>{delivery_available ? 'Docker inventory and delivery discovery' : 'Docker inventory'}<select name="docker_inventory" defaultValue={editing?.docker_inventory ? '1' : '0'}>
                    <option value="0">Disabled</option><option value="1">Inspect containers</option>
                </select></label>
                <label>Docker access<select name="docker_sudo" defaultValue={editing?.docker_sudo ? '1' : '0'}>
                    <option value="0">SSH user</option><option value="1">Noninteractive sudo</option>
                </select></label>
                <p>Supply a private key and pinned known_hosts entry in the <a href="/settings/secrets">managed credential</a>.</p>
                <div class="actions">
                    <button class="button" name="action" value="save">Save host</button>
                    {editing && <a href={path}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel" id="ansible-inventory">
            <header><h2>Import Ansible inventory</h2></header>
            {imported && <p class="notice" role="status">Imported {imported.added} Linux {imported.added === 1 ? 'host' : 'hosts'}. {imported.existing} already existed and {imported.skipped} had unsupported or incomplete SSH settings.</p>}
            <form method="post" encType="multipart/form-data" onSubmit={importInventory} class="settings-content settings-form">
                <label>Ansible inventory file<input type="file" name="inventory" accept=".yaml,.yml,.json" required/></label>
                <small>Upload static YAML or an <code>ansible-inventory --list</code> JSON export up to 512 KiB.</small>
                <label>Inventory group<input name="group" maxLength={120} placeholder="All groups"/></label>
                <label>Default SSH user<input name="ssh_user" maxLength={64}/></label>
                <Credential data={data} csrf={csrf} name="credential" label="Default managed SSH credential" kind="ssh"/>
                <small>A host can set its own user and credential reference. Add missing credentials before collecting inventory.</small>
                {upload.error && <p class="notice warning" role="alert">{upload.error}</p>}
                <button class="button" disabled={upload.pending}>{upload.pending ? 'Importing…' : 'Import inventory'}</button>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved Linux hosts</h2>{delivery_available && <a href="/settings/delivery-discovery">Delivery discovery results</a>}</header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.name}</strong><small>{row.target}</small>
                    {row.ansible_groups?.length > 0 && <small>Groups {row.ansible_groups.join(', ')}</small>}
                    {row.needs_credential && <small>Managed SSH credential required</small>}{row.status && <small>{row.operation === 'scan' ? 'APT scan' : row.operation === 'delivery' ? 'Delivery discovery' : row.operation === 'docker-inventory' ? 'Docker inventory' : 'Inventory'} · {row.status} {row.result}</small>}</span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View inventory</a>}
                    {row.docker_asset && <a href={'/assets/' + encodeURIComponent(row.docker_asset)}>View Docker inventory</a>}
                    <a href={path + '?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    <form method="post" action={path}>
                        <input type="hidden" name="_token" value={csrf.host}/>
                        <input type="hidden" name="id" value={row.id}/>
                        <button class="button secondary" name="action" value="discover" disabled={row.needs_credential}>Collect inventory</button>
                        {row.docker_inventory && <button class="button secondary" name="action" value="docker" disabled={row.needs_credential || !row.asset}>Collect Docker inventory</button>}
                        {delivery_available && <button class="button secondary" name="action" value="delivery" disabled={row.needs_credential}>Discover delivery services</button>}
                        <button class="button secondary" name="action" value="scan" disabled={row.needs_credential}>Scan APT packages</button>
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No Linux hosts configured.</p>}
        </section>
    </>;
}
