import { Credential } from './settings.jsx';
import { JenkinsCredentials } from './native-delivery-discovery.jsx';

export function ReleasePolling({ data, csrf }) {
    const { rows, editing, repositories = [], clusters = [] } = data;
    const action = '/settings/release-polling';
    return <>
        {editing && <section class="panel">
            <header><h2>Configure polling for {editing.title}</h2></header>
            <form method="post" action={action} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.release}/>
                <input type="hidden" name="change" value={editing.id}/>
                <input type="hidden" name="_settings_version" value={editing.settings_version}/>
                <Credential data={data} csrf={csrf} name="bitbucket_credential" label="Managed Bitbucket credential"
                    value={editing.bitbucket_credential} kind="json" required/>
                <label>Jenkins job URL<input name="jenkins_job" type="url" required defaultValue={editing.jenkins_job ?? ''} maxLength={512}/></label>
                <Credential data={data} csrf={csrf} name="jenkins_credential" label="Managed Jenkins credential"
                    value={editing.jenkins_credential} kind="json" placeholder="Use the saved server credential when empty"/>
                <Credential data={data} csrf={csrf} name="registry_credential" label="Managed registry pull credential"
                    value={editing.registry_credential} kind="json" placeholder="Use the saved registry credential when empty"/>
                <label>Infrastructure repository<select name="infra_connection" defaultValue={editing.infra_connection ?? ''}>
                    <option value="">Choose a managed repository</option>
                    {repositories.map(repository => <option key={repository.id} value={repository.id}>{repository.name}</option>)}
                </select></label>
                <label>Infrastructure branch<input name="infra_branch" defaultValue={editing.infra_branch ?? 'main'} maxLength={101}/></label>
                <label>Argo CD Application file<input name="infra_file" defaultValue={editing.infra_file ?? ''} maxLength={512}/></label>
                <label>Argo CD Application name<input name="application" defaultValue={editing.application ?? ''} maxLength={253}/></label>
                <label>Destination namespace<input name="namespace" defaultValue={editing.namespace ?? ''} maxLength={253}/></label>
                <label>Kubernetes connection<select name="cluster_connection" defaultValue={editing.cluster_connection ?? ''}>
                    <option value="">Choose a saved Kubernetes connection</option>
                    {clusters.map(cluster => <option key={cluster.id} value={cluster.id}>{cluster.name}</option>)}
                </select></label>
                <label>Kubernetes Deployment<input name="deployment" defaultValue={editing.deployment ?? ''} maxLength={253}/></label>
                <label>Application container<input name="container" defaultValue={editing.container ?? ''} maxLength={63}/></label>
                <label><input type="checkbox" name="scheduled" value="true" defaultChecked={editing.scheduled}/> Run scheduled release checks</label>
                <div class="actions"><button class="button">Save polling settings</button><a href={action}>Cancel edit</a></div>
            </form>
        </section>}
        <section class="panel">
            <header><h2>Published image remediations</h2>{data.queue_available !== false && <a href="/app/queue#release-trackers">Release queue</a>}</header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.title}</strong><small>{row.status ?? 'Polling unconfigured'}</small></span>
                <div class="actions">
                    <a href={'/remediations/' + encodeURIComponent(row.id) + '#release-tracking'}>View remediation</a>
                    {!(row.status === 'verified' || row.status === 'closed') &&
                        <a href={action + '?edit=' + encodeURIComponent(row.id)}>{row.configured ? 'Edit polling' : 'Configure polling'}</a>}
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No approved image remediations with a recorded Bitbucket publication.</p>}
        </section>
        {data.jenkins && <JenkinsCredentials records={data.jenkins} editing={data.jenkins_editor}
            token={csrf.jenkins} action={action + '/jenkins'} data={data} csrf={csrf}/>}
    </>;
}
