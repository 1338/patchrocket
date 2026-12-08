import { useEffect, useRef, useState } from 'preact/hooks';
import { api } from './api.js';
import { Credential } from './settings.jsx';

export function Compatibility({ data, csrf }) {
    const [provider, setProvider] = useState(data.provider);
    const [model, setModel] = useState(data.model);
    const [effort, setEffort] = useState(data.effort);
    const [models, setModels] = useState([]);
    const [discoveredEfforts, setDiscoveredEfforts] = useState(null);
    const [feedback, setFeedback] = useState({});
    const pending = useRef();
    const available = ['ollama', 'openai', 'codex'].includes(provider);
    const efforts = discoveredEfforts ?? (provider === 'ollama' ? ['off', 'on', 'low', 'medium', 'high']
        : ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);

    useEffect(() => () => pending.current?.abort(), []);

    function clearLookup({ catalog = false } = {}) {
        pending.current?.abort();
        setFeedback({});
        setDiscoveredEfforts(null);
        if (catalog) setModels([]);
    }

    async function discover(event, inspect) {
        const fields = new FormData(event.currentTarget.form);
        pending.current?.abort();
        const request = new AbortController();
        pending.current = request;
        setFeedback({ pending: true });
        try {
            const result = await api('/api/settings/providers/models', {
                method: 'POST', csrf: csrf.compatibility, preserveDraft: true, signal: request.signal,
                body: {
                    provider, model: inspect ? model : '', endpoint: fields.get('endpoint'),
                    ...(provider === 'openai' && { key: fields.get('key'), reference: fields.get('reference'),
                        clear_key: fields.has('clear_key') }),
                },
            });
            if (request.signal.aborted) return;
            if (inspect) {
                setDiscoveredEfforts(result.efforts);
                if (!result.efforts.includes(effort)) setEffort('');
                setFeedback({ message: result.efforts.length ? 'Reasoning options loaded.' : 'Use the provider default for this model.' });
            } else {
                setModels(result.models);
                setFeedback({ message: result.models.length ? 'Models loaded.' : 'The provider returned no compatible models.' });
            }
        } catch (error) {
            if (!request.signal.aborted) setFeedback({ error: error.message });
        }
    }

    function chooseModel(value) {
        clearLookup();
        setModel(value);
        setEffort('');
    }

    return <section class="panel">
        <header><h2>Composer compatibility repair</h2></header>
        {data.result && <p class="notice" role="status">{data.result}</p>}
        <form class="settings-content settings-form" method="post" action="/settings/compatibility">
            <input type="hidden" name="_token" value={csrf.compatibility}/>
            <label>Provider<select name="provider" value={provider} onChange={event => {
                clearLookup({ catalog: true });
                setProvider(event.currentTarget.value);
                setEffort('');
            }}>
                <option value="off">Off</option><option value="ollama">Ollama</option><option value="openai">OpenAI</option>
                <option value="replay">Recorded demo proposal</option><option value="codex">Codex CLI for the demo</option>
            </select></label>
            <label>Model<input name="model" value={model} onInput={event => chooseModel(event.currentTarget.value)}
                required={available} maxLength={200}/></label>
            <label>Ollama endpoint<input name="endpoint" type="url" defaultValue={data.endpoint} required={provider === 'ollama'}
                onInput={() => clearLookup({ catalog: true })}/></label>
            <label>Reasoning effort<select name="effort" value={effort} onChange={event => setEffort(event.currentTarget.value)}>
                <option value="">Provider default</option>
                {available && efforts.map(value => <option key={value} value={value}>{value}</option>)}
            </select></label>
            {available && <div class="actions">
                <button class="button secondary" type="button" disabled={feedback.pending} onClick={event => discover(event, false)}>Discover models</button>
                <button class="button secondary" type="button" disabled={feedback.pending || !model.trim()}
                    onClick={event => discover(event, true)}>Check reasoning options</button>
            </div>}
            {available && models.length > 0 && <label>Discovered models<select value={models.includes(model) ? model : ''}
                onChange={event => chooseModel(event.currentTarget.value)}>
                <option value="" disabled>Choose a model</option>
                {models.map(name => <option key={name}>{name}</option>)}
            </select></label>}
            {feedback.pending && <small role="status">Reading provider models…</small>}
            {feedback.message && <small role="status">{feedback.message}</small>}
            {feedback.error && <p class="notice warning" role="alert">{feedback.error}</p>}
            <label>Maximum attempts<input name="limit" type="number" min="0" max="3" required defaultValue={data.limit}/></label>
            <Credential data={data} csrf={csrf} name="reference" label="OpenAI managed credential" value={data.reference}
                kind="openai" onValueChange={() => clearLookup({ catalog: true })}/>
            <label>OpenAI API key<input name="key" type="password" autoComplete="new-password" maxLength={2048}
                onInput={() => clearLookup({ catalog: true })} placeholder={data.key_configured ? 'Saved key' : ''}/></label>
            <label><input name="clear_key" type="checkbox" value="true" onChange={() => clearLookup({ catalog: true })}/> Remove saved API key</label>
            <label><input name="cloud_source" type="checkbox" value="true" defaultChecked={data.cloud_source}/>
                Allow sending the repository’s selected PHP files to OpenAI</label>
            <button class="button">Save compatibility settings</button>
        </form>
    </section>;
}
