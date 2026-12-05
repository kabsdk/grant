-- +goose Up
-- Who can ask for a service's roles in My account: the members of these
-- groups, however they have the group. A service with none is for everyone.
-- A retired group stays listed and lets nobody in, so retiring it never opens
-- the service to everyone.
CREATE TABLE service_audience (
    service_id uuid NOT NULL REFERENCES services(id),
    group_id uuid NOT NULL REFERENCES groups(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (service_id, group_id)
);
CREATE INDEX service_audience_group ON service_audience (group_id);

-- +goose Down
DROP TABLE service_audience;
