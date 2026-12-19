CREATE TABLE inbound_sms_assemblies (
    id INTEGER PRIMARY KEY,
    sender TEXT NOT NULL,
    address_type INTEGER NOT NULL,
    reference INTEGER NOT NULL,
    total INTEGER NOT NULL,
    dcs INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_inbound_sms_assembly_lookup
    ON inbound_sms_assemblies (sender, address_type, reference, total, dcs);
CREATE INDEX idx_inbound_sms_assembly_expiry ON inbound_sms_assemblies (created_at);

CREATE TABLE inbound_sms_parts (
    assembly_id INTEGER NOT NULL REFERENCES inbound_sms_assemblies (id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    service_center_timestamp BLOB NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (assembly_id, sequence)
);
