import { useState } from 'preact/hooks';
import { api } from './api.js';
import { MaintenanceWindow, WindowFields } from './maintenance-window.jsx';

const hostSettings = '/settings/linux-hosts';
export const maintenanceSchedulesUrl = hostSettings + '?maintenance_schedules=1';

export function SavedSchedulePicker({ schedules, selected, onSelect, disabled, emptyLabel }) {
    const schedule = schedules.find(schedule => schedule.id === selected);
    return <>
        {schedules.length > 0 && <label>Saved maintenance schedule
            <select name="window_template" value={selected} disabled={disabled} onChange={event => onSelect(event.currentTarget.value)}>
                <option value="">{emptyLabel}</option>
                {schedules.map(schedule => <option key={schedule.id} value={schedule.id}>{schedule.name}</option>)}
            </select>
        </label>}
        {schedule && <>
            <input type="hidden" name="schedule_revision" value={schedule.revision}/>
            <MaintenanceWindow schedule={schedule.window} occurrence={schedule.occurrence}/>
        </>}
    </>;
}

export function ScheduleFields({ schedules, disabled }) {
    const [selected, setSelected] = useState('');
    return <>
        <SavedSchedulePicker schedules={schedules} selected={selected} onSelect={setSelected} disabled={disabled}
            emptyLabel="Use custom dates or leave unrestricted"/>
        {!selected && <WindowFields disabled={disabled}/>}
    </>;
}

export function ArchiveScheduleFields({ schedules, disabled }) {
    const [selected, setSelected] = useState('');
    return schedules.length > 0 && <details>
        <summary>Maintenance window (optional)</summary>
        <SavedSchedulePicker schedules={schedules} selected={selected} onSelect={setSelected} disabled={disabled}
            emptyLabel="No maintenance schedule"/>
    </details>;
}

export function MaintenanceSchedules({ records, token }) {
    const [editing, setEditing] = useState(null);
    const [submission, setSubmission] = useState({});

    async function submit(event) {
        event.preventDefault();
        if (submission.pending) return;
        const body = new URLSearchParams(new FormData(event.currentTarget));
        body.set('action', event.submitter.value);
        setSubmission({ pending: true });
        try {
            await api(maintenanceSchedulesUrl, { method: 'POST', body, preserveDraft: true });
            location.reload();
        } catch (error) {
            setSubmission({ error: error.message });
        }
    }

    return <section class="panel" aria-labelledby="maintenance-schedules-heading">
        <header>
            <h2 id="maintenance-schedules-heading">Maintenance schedules</h2>
            <a href={hostSettings + '#saved-linux-hosts'}>All Linux hosts</a>
        </header>
        <form key={editing?.id ?? 'new'} class="settings-content" onSubmit={submit}>
            <h3>{editing ? 'Edit maintenance schedule' : 'Add maintenance schedule'}</h3>
            <input type="hidden" name="_token" value={token}/>
            <input type="hidden" name="window_template" value={editing?.id ?? ''}/>
            <input type="hidden" name="schedule_revision" value={editing?.revision ?? 0}/>
            <label>Schedule name<input name="schedule_name" required maxLength={100}
                defaultValue={editing?.name ?? ''} disabled={submission.pending}/></label>
            <WindowFields window={editing?.window} disabled={submission.pending}/>
            <p>APT and DNF batches use a copy of the schedule at submission.</p>
            <div class="actions">
                <button class="button" value="linux_maintenance_schedule_save" disabled={submission.pending}>
                    {editing?.archived ? 'Save and restore schedule' : 'Save schedule'}
                </button>
                {editing && <button class="button secondary" type="button" disabled={submission.pending}
                    onClick={() => { setEditing(null); setSubmission({}); }}>Add another schedule</button>}
            </div>
            {submission.error && <p class="notice warning" role="alert">{submission.error}</p>}
        </form>
        {records.map(record => <div key={record.id} class="asset-row">
            <span>
                <strong>{record.name}</strong>
                <small>{record.archived ? 'Archived' : record.available ? 'Available' : 'No remaining windows'}</small>
                <MaintenanceWindow schedule={record.window} occurrence={record.occurrence}/>
            </span>
            <div class="actions">
                <button type="button" class="button secondary" disabled={submission.pending}
                    onClick={() => { setEditing(record); setSubmission({}); }}>Edit {record.name}</button>
                {!record.archived && <form onSubmit={submit}>
                    <input type="hidden" name="_token" value={token}/>
                    <input type="hidden" name="window_template" value={record.id}/>
                    <input type="hidden" name="schedule_revision" value={record.revision}/>
                    <button class="button secondary" value="linux_maintenance_schedule_archive" disabled={submission.pending}>
                        Archive {record.name}
                    </button>
                </form>}
            </div>
        </div>)}
    </section>;
}
