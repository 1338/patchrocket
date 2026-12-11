import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { Credential, SettingsActionForm } from './settings.jsx';

function Token({ value }) {
    return <input type="hidden" name="_token" value={value}/>;
}

const identityProvidersAnchor = '#identity-providers';

function accessAuditHref(target) {
    return '/settings/audit?' + new URLSearchParams({ kind: 'account_access', target });
}

function ProviderForm({ data, csrf }) {
    const provider = data.editing_provider;
    const type = provider?.type ?? data.provider_type;
    const [alias, setAlias] = useState(provider?.alias ?? '');
    const panel = useRef(null);
    useLayoutEffect(() => panel.current?.focus(), []);
    const normalizedAlias = alias.trim().toLowerCase();
    const callback = /^[a-z0-9][a-z0-9-]{0,31}$/.test(normalizedAlias)
        ? data.callback_template.replace('/callback-alias/callback', '/' + normalizedAlias + '/callback') : '';
    if (!type) return <section class="panel" ref={panel} tabIndex={-1} aria-labelledby="provider-form-title"><header><h2 id="provider-form-title">Select authentication type</h2></header><form class="settings-content settings-form" action="/settings/access">
        <input type="hidden" name="add" value="provider"/>
        <label>Authentication type<select name="type" required><option value="">Select a type</option>{Object.entries(data.types).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
        <button class="button">Continue</button>
    </form></section>;
    const mappings = map => Object.entries(map ?? {}).map(([key, role]) => key + '=' + (role || 'deny')).join('\n');
    return <section class="panel" ref={panel} tabIndex={-1} aria-labelledby="provider-form-title">
        <header><h2 id="provider-form-title">{provider ? 'Edit identity provider' : 'Add identity provider'}</h2><a href={'/settings/access' + identityProvidersAnchor}>Back to access</a></header>
        <SettingsActionForm csrf={csrf} action="provider" path="/settings/access/provider" fields={{ type }} draftToken="access-provider"
            className="settings-content settings-form" apiPath="/api/settings/access" destination={'/settings/access' + identityProvidersAnchor}
            pendingMessage="Saving identity provider…">
            <label>Provider alias<input name="alias" value={alias} required readOnly={Boolean(provider)} maxLength={32}
                onInput={event => setAlias(event.currentTarget.value)}/></label>
            <label>Callback URL<input value={callback} readOnly placeholder="Enter the provider alias" onFocus={event => event.currentTarget.select()}/></label>
            {['oidc','microsoft'].includes(type) && <label>OIDC issuer URL<input name="issuer" defaultValue={provider?.issuer} maxLength={512} required/></label>}
            <label>Client ID<input name="client_id" defaultValue={provider?.client_id} maxLength={255} required/></label>
            {!data.local_provider_secrets_only && <Credential data={data} csrf={csrf} name="reference" label="Managed client secret" value={provider?.reference} kind="oauth"/>}
            <label>{data.local_provider_secrets_only ? 'Client secret' : 'Or enter an encrypted local client secret'}<input name="secret" type="password" autocomplete="new-password" placeholder={provider?.has_secret ? 'Client secret saved' : ''}/></label>
            <label>Additional scopes<input name="additional_scopes" defaultValue={provider?.additional_scopes}/></label>
            <label>Unmapped accounts<select name="default_role" defaultValue={provider?.default_role ?? ''}><option value="">Deny access</option><option value="viewer">Viewer</option></select></label>
            <label>Subject role mappings<textarea name="subjects" rows={3} defaultValue={mappings(provider?.subjects)} placeholder="provider-subject-id=viewer"/></label>
            {!['github','facebook'].includes(type) && <>
                <label>OIDC claim name<input name="claim" defaultValue={provider?.claim} placeholder="groups"/></label>
                <label>OIDC claim role mappings<textarea name="claims" rows={3} defaultValue={mappings(provider?.claims)} placeholder="release-engineering=operator"/></label>
            </>}
            <small>Register the callback URL with the identity provider. Use one mapping per line. Subject mappings take precedence.</small>
            <div class="actions"><button class="button">{provider ? 'Save provider' : 'Add provider'}</button><a href={'/settings/access' + identityProvidersAnchor}>Cancel</a></div>
        </SettingsActionForm>
    </section>;
}

export function Access({ data, csrf, notices }) {
    const providers = useRef(null);
    useLayoutEffect(() => {
        if (location.hash === identityProvidersAnchor) providers.current?.focus();
    }, []);
    if (!data.enabled) return <section class="panel"><header><h2>Enable dashboard sign-in</h2></header>
        <div class="settings-content"><p>Generate a setup code with <code>patchrocket bootstrap</code>.</p><a href="/setup">Open setup</a></div>
    </section>;
    if (data.editing_provider || data.access_view === 'provider') return <ProviderForm data={data} csrf={csrf}/>;
    if (data.editing_account || data.access_view === 'account') {
        const account = data.editing_account;
        return <section class="panel"><header><h2>{account ? 'Edit local account' : 'Add local account'}</h2></header>
            <form class="settings-content settings-form" method="post" action="/settings/access/account">
                <Token value={csrf.account}/>
                <label>Username<input name="username" defaultValue={account?.username} readOnly={Boolean(account)} required maxLength={40}/></label>
                <label>Password<input name="password" type="password" autocomplete="new-password" minLength={12} maxLength={72} required={!account}/></label>
                <label>Role<select name="role" defaultValue={account?.role ?? 'viewer'}>{Object.entries(data.roles).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
                <div class="actions"><button class="button">Save account</button><a href="/settings/access">Cancel</a></div>
            </form></section>;
    }
    return <>
        {!data.identity_providers_only && <section class="panel"><header><h2>Local accounts</h2><a class="button" href="/app/users">Manage users</a></header>
            {Object.values(data.accounts).map(account => <div class="asset-row" key={account.username}>
                <span>{account.username}<small>{data.roles[account.role]}</small></span>
                {!account.bootstrap && <form method="post" action="/settings/access/account-remove">
                    <Token value={csrf['account-remove']}/><input type="hidden" name="username" value={account.username}/>
                    <button class="button secondary">Remove</button>
                </form>}
            </div>)}
        </section>}
        <section class="panel" id="public-origin">
            <header><h2>Public dashboard origin</h2><a href={accessAuditHref('public_origin')}>View origin changes</a></header>
            <form class="settings-content settings-form" method="post" action="/settings/access/public-origin">
                <Token value={csrf['public-origin']}/>
                <label>HTTPS origin<input name="origin" type="url" maxLength={264} placeholder="https://patchrocket.example"
                    aria-describedby="public-origin-hint"
                    defaultValue={data.public_origin ?? ''}/></label>
                <small id="public-origin-hint">Enter the HTTPS address clients will use, including a port if needed. Leave blank for loopback access only.</small>
                <details>
                    <summary>Reverse proxy requirements</summary>
                    <p>Keep PatchRocket listening on loopback. Terminate TLS at the proxy, preserve the public <code>Host</code> header, and strip <code>Forwarded</code> and <code>X-Forwarded-*</code> headers before sending requests upstream.</p>
                    <p>Keep your loopback or SSH session available while you test the HTTPS address. Register the callback URL shown for each identity provider after saving the origin.</p>
                </details>
                <div class="actions"><button class="button">Save public origin</button>
                    {data.public_origin && <a href={data.public_origin} target="_blank" rel="noopener noreferrer">Open saved HTTPS address (new tab)</a>}
                </div>
            </form>
        </section>
        <section class="panel" id="identity-providers" ref={providers} tabIndex={-1} aria-labelledby="identity-providers-title">
            <header><h2 id="identity-providers-title">Identity providers</h2><a class="button" href="/settings/access?add=provider">Add identity provider</a></header>
            {notices?.length > 0 && <div class="settings-content">{notices}</div>}
            {Object.values(data.providers).map(provider => <div class="asset-row" key={provider.alias}>
                <div class="anywhere">{provider.alias}<small>{data.types[provider.type]} · <code>{provider.callback}</code></small>
                    <details>
                        <summary>Test sign-in</summary>
                        <p>Copy this URL into a private browser window. Sign in with a mapped test account and verify the resulting dashboard role.</p>
                        <label>Sign-in test URL<input readOnly value={provider.callback.replace(/\/callback$/, '/start')}
                            onFocus={event => event.currentTarget.select()}/></label>
                    </details>
                </div>
                <div class="actions"><a href={'/settings/access?provider=' + encodeURIComponent(provider.alias)}>Edit</a>
                    <a href={accessAuditHref(provider.alias)} aria-label={'View audit history for ' + provider.alias}>Audit history</a>
                    <form method="post" action="/settings/access/provider-remove">
                        <Token value={csrf['provider-remove']}/><input type="hidden" name="alias" value={provider.alias}/>
                        <button class="button secondary">Remove</button>
                    </form>
                </div></div>)}
        </section>
    </>;
}
