# Secret shapes in event payloads

The estate's recurring secret incidents are placement errors, not
exfiltration: a key pasted into a work-order note, a config echoed into
an event stream, a token quoted in a log line. By the time a human reads
the stream, the value has been copied into indexes and backups.

Detection shape: `stack_secret_shaped_value` matches the well-known
shapes (AWS access key ids, GitHub token prefixes, Slack tokens,
private-key headers, API key prefixes) in the `payload` field of stack
events. It fires on shape, not on validity — a fired rule means "a
secret-shaped string reached a place secrets must not be", and the
response is rotation plus placement cleanup, never quoting the value
back (PD-4).
