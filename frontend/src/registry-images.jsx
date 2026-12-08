import { useState } from 'preact/hooks';
import { Credential } from './settings.jsx';

export function RegistryImages({ data, csrf }) {
    const { rows, editing, registry_credentials: credentials, credential_editor: credentialEditor } = data;
    const [host, setHost] = useState(credentialEditor?.host ?? '');
    const action = '/settings/registry-images';
    const credentialAction = action + '/credential';
    return <>
        <section class="panel">
            <header><h2>{editing ? 'Edit registry image' : 'Add registry image'}</h2></header>
            <form method="post" action={action} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.registry}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>Immutable registry reference<input name="target" required maxLength={1024} defaultValue={editing?.target}
                    placeholder="registry.example/image@sha256:…"/></label>
                <label>Linux platform<input name="platform" maxLength={43} required
                    defaultValue={editing?.platform ?? 'linux/amd64'} placeholder="linux/amd64"/></label>
                <Credential data={data} csrf={csrf} name="credential" label="Managed registry credential"
                    value={editing?.credential} kind="json"/>
                <label>Source repository asset ID<input name="repository" maxLength={64}
                    defaultValue={editing?.repository ?? ''} placeholder="Optional 64-character ID"/></label>
                <label>Scan interval in minutes (0 for manual)<input name="interval" type="number" min={0} max={43200}
                    defaultValue={editing?.interval ?? 0} required/></label>
                <div class="actions"><button class="button">Save and scan</button>
                    {editing && <a href={action}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved registry images</h2></header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.name}</strong><small>{row.target}</small>{row.result && <small>{row.result}</small>}</span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View asset</a>}
                    <a href={action + '?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    <form method="post" action={action}>
                        <input type="hidden" name="_token" value={csrf.registry}/>
                        <input type="hidden" name="id" value={row.id}/>
                        <button class="button secondary" name="action" value="scan">Scan</button>
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No registry images configured.</p>}
        </section>
        {credentials && <section class="panel" id="registry-host-credentials">
            <header><h2>Registry host credentials</h2></header>
            <form method="post" action={credentialAction} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.credential}/>
                <label>Registry host<input name="host" required maxLength={259} value={host} onInput={event => setHost(event.currentTarget.value)} placeholder="registry.example"/></label>
                <Credential data={data} csrf={csrf} name="reference" label="Managed credential"
                    value={credentialEditor?.reference} kind="registry" testTarget={host} testToken={csrf['manager-test']} required/>
                <div class="actions"><button class="button">Save host credential</button></div>
            </form>
            {credentials.map(record => <div key={record.host} class="asset-row">
                <span><strong>{record.host}</strong><small>{record.reference}</small></span>
                <form method="post" action={credentialAction}>
                    <input type="hidden" name="_token" value={csrf.credential}/>
                    <input type="hidden" name="host" value={record.host}/>
                    <button class="button secondary" name="action" value="remove">Remove</button>
                </form>
            </div>)}
        </section>}
    </>;
}
