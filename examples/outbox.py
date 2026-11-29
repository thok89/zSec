"""Integration pattern, not a standalone outbox worker or migration."""
import json
from zsec import new_event, AuditEvent, validate

def enqueue(db,principal,tenant_id,resource_id,correlation_id):
    event = new_event(principal,tenant_id,action='file.created',resource_type='file',
                      resource_id=resource_id,correlation_id=correlation_id)
    # App-owned outbox table must exist; use the same transaction as resource creation.
    db.execute('INSERT INTO audit_outbox(event_id,company_id,payload) VALUES (%s,%s,%s::jsonb)',
               (event.event_id,event.company_id,json.dumps(event.model_dump(mode='json',exclude_none=True))))
    return event.event_id

def deliver_persisted(client,payload):
    # Worker owns claim/lock, backoff, dead-letter handling, monitoring and marking delivered.
    return client.deliver(validate(AuditEvent,payload))
