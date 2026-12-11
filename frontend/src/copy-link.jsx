import { useLayoutEffect, useRef, useState } from 'preact/hooks';

export function CopyLink({ href = location.pathname, label = 'Copy link' }) {
    return <CopyValue value={new URL(href, location.origin).href} label={label} subject="Link" type="url"/>;
}

export function CopyCommand({ command, label = 'Copy command' }) {
    return <CopyValue value={command} label={label} subject="Command"/>;
}

export function CopyValue({ value, label, subject, type = 'text' }) {
    const [feedback, setFeedback] = useState(null);
    const button = useRef(null);
    const field = useRef(null);
    const copied = feedback?.value === value ? feedback.copied : null;

    useLayoutEffect(() => {
        if (copied === false && document.activeElement === button.current) {
            field.current?.focus();
            field.current?.select();
        }
    }, [feedback, copied]);

    async function copy() {
        try {
            await navigator.clipboard.writeText(value);
            setFeedback({ value, copied: true });
        } catch {
            setFeedback({ value, copied: false });
        }
    }

    return <>
        <button type="button" class="button secondary" ref={button} onClick={copy}>{label}</button>
        <small class="copy-link-status" role="status">
            {copied === null ? '' : copied ? subject + ' copied.' : 'Copy this ' + subject.toLowerCase() + '.'}
        </small>
        {copied === false && <label class="filter-field copy-link-field">
            <span class="visually-hidden">{subject} to copy</span>
            <input type={type} readOnly value={value} ref={field}/>
        </label>}
    </>;
}
