import { useState } from 'preact/hooks';
import { Credential, CredentialReferenceTest } from './settings.jsx';

const providers = {
    vault: 'HashiCorp Vault KV',
    aws: 'AWS Secrets Manager',
    azure: 'Azure Key Vault',
    gcp: 'Google Cloud Secret Manager',
    onepassword: '1Password',
};

export function SecretManagers({ data, csrf }) {
    const [reference, setReference] = useState('');
    const [editing, setEditing] = useState(null);
    const [kind, setKind] = useState('vault');
    const [receipt, setReceipt] = useState(null);
    const [saving, setSaving] = useState(false);
    const writers = data.managers.filter(manager => manager.kind === 'vault' && manager.has_writer);
    async function store(event) {
        event.preventDefault();
        if (saving) return;
        const form = event.currentTarget;
        setSaving(true);
        setReceipt(null);
        try {
            const response = await fetch('/api/settings/secrets/bundle', {
                method: 'POST', body: new URLSearchParams(new FormData(form)),
            });
            const result = await response.json();
            if (!response.ok || !result.reference) throw new Error(result.error);
            form.reset();
            setReceipt({ reference: result.reference });
        } catch {
            setReceipt({ error: 'Could not store the credential. Check the Vault connection and bundle.' });
        } finally {
            setSaving(false);
        }
    }
    const edit = manager => {
        setEditing(manager);
        setKind(manager.kind);
    };
    return <>
        <section class="panel">
            <header><h2>{editing ? 'Edit secrets manager' : 'Add secrets manager'}</h2></header>
            <form key={editing?.name ?? 'new'} method="post" action="/settings/secrets/manager" class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.manager}/>
                <label>Name<input name="name" required maxLength={32} pattern="[a-z0-9](?:[a-z0-9]|-)*"
                    defaultValue={editing?.name} readOnly={Boolean(editing)}/></label>
                <label>Provider<select name="kind" value={kind} onChange={event => setKind(event.currentTarget.value)}>
                    {Object.entries(providers).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
                </select></label>
                {['vault', 'aws', 'gcp'].includes(kind) && <label>{{ vault: 'KV mount', aws: 'Region', gcp: 'Project' }[kind]}
                    <input key={kind} name="scope" required maxLength={128} defaultValue={editing?.kind === kind ? editing.scope : ''}/></label>}
                {kind === 'vault' && <>
                    <label>Vault address<input name="address" type="url" maxLength={512} defaultValue={editing?.address ?? ''}
                        placeholder="Use the Vault CLI configuration when empty"/></label>
                    <label>Vault read token<input name="token" type="password" maxLength={4096} autocomplete="new-password"
                        placeholder={editing?.has_token ? 'Leave blank to keep saved token' : ''}/></label>
                    <label>Vault write token<input name="writer" type="password" maxLength={4096} autocomplete="new-password"
                        placeholder={editing?.has_writer ? 'Leave blank to keep saved token' : ''}/></label>
                    {editing?.has_writer && <label><input name="clear_writer" type="checkbox" value="1"/> Remove saved write token</label>}
                </>}
                <div class="actions">
                    <button class="button">Save manager</button>
                    {editing && <button class="button secondary" type="button" onClick={() => { setEditing(null); setKind('vault'); }}>Cancel edit</button>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved secrets managers</h2></header>
            {data.managers.map(manager => <div key={manager.name} class="asset-row">
                <span><strong>{manager.name}</strong><small>{providers[manager.kind] ?? manager.kind}{manager.scope ? ' · ' + manager.scope : ''}</small></span>
                <div class="actions">
                    {providers[manager.kind] && <button class="button secondary" type="button" onClick={() => edit(manager)}>Edit</button>}
                    <form method="post" action="/settings/secrets/manager">
                        <input type="hidden" name="_token" value={csrf.manager}/>
                        <input type="hidden" name="name" value={manager.name}/>
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {data.managers.length === 0 && <p class="empty">No secrets managers configured.</p>}
        </section>
        <section class="panel">
            <header><h2>Check a managed credential</h2></header>
            <div class="settings-content settings-form">
                <label>Managed credential reference<input value={reference} maxLength={1057}
                    placeholder="manager:secret" onInput={event => setReference(event.currentTarget.value)}/></label>
                <CredentialReferenceTest reference={reference} token={csrf['manager-test']}/>
            </div>
        </section>
        {writers.length > 0 && <section class="panel">
            <header><h2>Store a Vault credential</h2></header>
            <form class="settings-content settings-form" onSubmit={store}>
                <input type="hidden" name="_token" value={csrf.bundle}/>
                <label>Vault manager<select name="name">{writers.map(manager => <option value={manager.name} key={manager.name}>{manager.name}</option>)}</select></label>
                <label>Credential JSON<textarea name="bundle" required rows={5} maxLength={100000} autocomplete="off"/></label>
                <button class="button" disabled={saving}>{saving ? 'Storing credential…' : 'Store credential'}</button>
                {receipt?.reference && <p role="status">Credential reference <code>{receipt.reference}</code></p>}
                {receipt?.error && <p role="alert">{receipt.error}</p>}
            </form>
        </section>}
        <section class="panel">
            <header><h2>Import Ansible Vault</h2></header>
            <form method="post" action="/settings/secrets/ansible" class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.ansible}/>
                <label>Name<input name="name" required maxLength={32} pattern="[a-z0-9](?:[a-z0-9]|-)*"/></label>
                <Credential data={data} csrf={csrf} name="password_reference" label="Password reference" kind="ansible" required/>
                <label>Encrypted Vault document<textarea name="ciphertext" required rows={6} maxLength={524288} autocomplete="off"/></label>
                <label>Field mapping<textarea name="mapping" rows={3} placeholder="client_secret=oauth_client_secret"/></label>
                <button class="button">Import vault</button>
            </form>
        </section>
    </>;
}
