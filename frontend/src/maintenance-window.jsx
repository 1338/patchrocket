import { UtcTime } from './settings.jsx';

export function WindowRange({ window }) {
    return <><UtcTime value={window.starts_at}/> to <UtcTime value={window.ends_at}/></>;
}

export function MaintenanceWindow({ schedule, occurrence, dispatched = false }) {
    if (!schedule) return null;
    const recurring = schedule.repeat_weeks > 0;
    return <>
        {schedule.schedule && <p>Schedule {schedule.schedule.name} · Revision {schedule.schedule.revision}</p>}
        <p>{recurring ? 'First maintenance window' : 'Maintenance window'} <WindowRange window={schedule}/>
            {recurring && <> · {schedule.repeat_weeks} additional weekly {schedule.repeat_weeks === 1 ? 'window' : 'windows'}</>}
        </p>
        {recurring && occurrence && <p>{dispatched ? 'Dispatch window' : 'Current or next window'} <WindowRange window={occurrence}/></p>}
    </>;
}

export function WindowFields({ window, disabled = false }) {
    const inputTime = value => value == null ? '' : new Date(value * 1000).toISOString().slice(0, 16);
    return <>
        <label>Window starts (UTC)<input name="window_start" type="datetime-local"
            defaultValue={inputTime(window?.starts_at)} disabled={disabled}/></label>
        <label>Window ends (UTC)<input name="window_end" type="datetime-local"
            defaultValue={inputTime(window?.ends_at)} disabled={disabled}/></label>
        <label>Additional weekly windows<input name="window_repeats" type="number" min="0" max="8" step="1"
            defaultValue={window?.repeat_weeks ?? 0} disabled={disabled}/></label>
    </>;
}
