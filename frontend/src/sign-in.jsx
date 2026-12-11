import { useEffect, useRef } from 'preact/hooks';
import { CopyCommand } from './copy-link.jsx';
import '../../public/auth.css';

function SetupCommand({ command, label }) {
    return <div class="auth-setup-command">
        <p><code>{command}</code></p>
        <CopyCommand command={command} label={label}/>
    </div>;
}

export function SignIn({ view, data, csrf, notices }) {
    const setup = view === 'setup';
    const expires = setup && data.code_ready && data.code_expires_at
        ? new Date(data.code_expires_at * 1000)
        : null;
    const previewRole = /^patchrocket-(admin|operator|viewer)-\d+\.localhost$/.exec(location.hostname)?.[1];
    const previewAccount = Array.from(document.querySelectorAll('meta[name="patchrocket-preview-account"]'))
        .find(meta => meta.dataset.role === previewRole)?.content;
    const username = data.username || (setup ? 'admin' : previewAccount || '');
    const setupError = useRef(null);
    useEffect(() => {
        if (setup && data.error) setupError.current?.focus();
    }, [setup, data.error]);
    const inheritedAnchor = data.return && !data.return.includes('#') ? location.hash : '';
    const returnPath = data.return ? data.return + inheritedAnchor : '';
    const releaseCompose = 'docker compose -f patchrocket-compose.yaml';
    const checkoutCompose = 'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml';
    const setupRecovery = <>
        <p>Generate a one-time setup code on the PatchRocket host, then reload this page. Keep the new code private.</p>
        {data.compose_quickstart && <>
            <p>For the release Compose quickstart, run this from the installation directory.</p>
            <SetupCommand command={releaseCompose + ' run --rm --no-deps initialize bootstrap'}
                label="Copy Compose recovery command"/>
            <details>
                <summary>I installed from a source checkout</summary>
                <SetupCommand command={checkoutCompose + ' run --rm --no-deps initialize bootstrap'}
                    label="Copy checkout recovery command"/>
            </details>
        </>}
        <p>For a standalone installation, run the bootstrap command with the dashboard’s database.</p>
        <SetupCommand command={data.bootstrap_command ?? 'patchrocket bootstrap'} label="Copy standalone recovery command"/>
    </>;
    return <main class="auth-shell">
        <div class="brand"><span class="brand-icon" aria-hidden="true">⌁</span>Patch<span>Rocket</span></div>
        <section class="panel">
            <header><h1>{setup ? 'Set up dashboard access' : 'Sign in'}</h1></header>
            <div class="settings-content">
                {data.error && <p class="notice" role="alert" ref={setupError} tabIndex={setup ? -1 : undefined}>{data.error}</p>}
                {(notices.error ?? []).map((error, index) => <p key={index} class="notice" role="alert">{error}</p>)}
                {expires && <p class="form-hint">The setup code expires at{' '}
                    <time dateTime={expires.toISOString()}>{expires.toLocaleString(undefined, {
                        month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short',
                    })}</time>.
                </p>}
                {setup && !data.code_ready ? setupRecovery : <form class="settings-form" method="post" action={setup ? '/setup' : '/login'}>
                    <input type="hidden" name="_token" value={csrf[view]}/>
                    {!setup && returnPath && <input type="hidden" name="return" value={returnPath}/>}
                    {setup && <label>One-time setup code<input type="password" name="code" autocomplete="off" required maxLength={40}
                        autoFocus={!data.error}/></label>}
                    <label>Username<input name="username" defaultValue={username} maxLength={40}
                        autocomplete="username" required autoFocus={!setup && !username}/></label>
                    <div><label>Password<input type="password" name="password" maxLength={setup ? undefined : 72}
                        aria-describedby={setup ? 'setup-password-hint' : undefined}
                        onInput={setup ? ({ currentTarget }) => {
                            const length = new TextEncoder().encode(currentTarget.value).length;
                            currentTarget.setCustomValidity(length > 0 && (length < 12 || length > 72)
                                ? 'Enter a password between 12 and 72 bytes.' : '');
                        } : undefined}
                        autocomplete={setup ? 'new-password' : 'current-password'} required autoFocus={!setup && Boolean(username)}/></label>
                        {setup && <p class="form-hint" id="setup-password-hint">Use 12 to 72 bytes. Some characters use more than one byte.</p>}
                    </div>
                    <button class="button">{setup ? 'Create administrator' : 'Sign in'}</button>
                </form>}
                {setup && data.code_ready && <details>
                    <summary>Where do I find the setup code?</summary>
                    {data.compose_quickstart && <>
                        <p>For the release Compose quickstart, open a terminal on the PatchRocket host and read the initializer log from the installation directory.</p>
                        <SetupCommand command={releaseCompose + ' logs initialize'} label="Copy initializer log command"/>
                        <details>
                            <summary>I installed from a source checkout</summary>
                            <SetupCommand command={checkoutCompose + ' logs initialize'} label="Copy checkout initializer log command"/>
                        </details>
                    </>}
                    <p>For a standalone installation, look for the code in the dashboard’s first-start output or the output from the bootstrap command. Keep the code private.</p>
                </details>}
                {setup && data.code_ready && <details>
                    <summary>I lost the setup code</summary>
                    <p>Issuing a replacement invalidates the previous code.</p>
                    {setupRecovery}
                </details>}
                {data.providers?.length > 0 && <nav class="auth-provider-list" aria-label="Identity providers">
                    {data.providers.map(provider => {
                        const url = new URL(provider.url, location.origin);
                        if (inheritedAnchor) url.searchParams.set('return', returnPath);
                        return <a key={provider.alias} class="button secondary" href={url.href}>{provider.label} · {provider.alias}</a>;
                    })}
                </nav>}
            </div>
        </section>
    </main>;
}
