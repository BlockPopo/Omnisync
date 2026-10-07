const PAYLOAD_FIELDS_BY_VENDOR = {
  Apache: ['request_body', 'uri'],
  'MS-Exchange': ['attachment_name', 'subject', 'sender'],
}

export function extractSuspiciousPayload(log) {
  const details = log.Details ?? {}
  const riskField = (PAYLOAD_FIELDS_BY_VENDOR[log.Vendor] ?? []).find((field) => details[field])

  return {
    eventId: log.Event_ID,
    vendor: log.Vendor,
    field: riskField ?? 'details',
    value: riskField ? String(details[riskField]) : JSON.stringify(details),
  }
}
