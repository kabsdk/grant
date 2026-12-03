-- +goose Up
-- Forgot password lets whoever controls a person's mailbox choose their LDAP
-- password, which signs in to everything. A group can turn that off for its
-- members, so a mailbox is not the key to privileged accounts. Existing
-- groups keep allowing it.
ALTER TABLE groups ADD COLUMN self_service_password_reset boolean NOT NULL DEFAULT true;

-- grant_password_reset_blockers is the one answer to "may this person reset
-- their password through their mailbox, and if not, why": every active group
-- that turns it off and that the person would have in LDAP, with how they get
-- it. via_type is direct (a member of the group itself), group (through a
-- group they are a member of, via_id) or role (through a role they hold,
-- via_id). A group reached in several ways has a row for each.
--
-- The membership rules are exactly LDAP's (effectiveAccess in
-- internal/application/impact.go): only active people, roles and groups and
-- only current links count, a role counts through role_holders (r_iam_user
-- included), and includes are followed through active groups only. Disabled
-- and retired groups therefore block nobody. Only people reset passwords;
-- service accounts and the break-glass administrator get no rows.
-- +goose StatementBegin
CREATE FUNCTION grant_password_reset_blockers(person uuid)
RETURNS TABLE(group_id uuid, group_name text, group_display_name text,
    via_type text, via_id uuid, via_name text, via_display_name text)
LANGUAGE sql STABLE AS $$
WITH RECURSIVE member AS (
    SELECT id FROM users WHERE id = person AND status = 'active' AND kind = 'person' AND NOT is_break_glass
), seeds(via_type, via_id, group_id) AS (
    SELECT 'direct', grp.id, grp.id FROM member
    JOIN user_group_memberships membership ON membership.user_id = member.id AND membership.ended_at IS NULL
    JOIN groups grp ON grp.id = membership.group_id AND grp.status = 'active'
    UNION
    SELECT 'role', role.id, grp.id FROM member
    JOIN role_holders holder ON holder.user_id = member.id
    JOIN roles role ON role.id = holder.role_id AND role.status = 'active'
    JOIN role_group_grants edge ON edge.source_role_id = role.id AND edge.ended_at IS NULL
    JOIN groups grp ON grp.id = edge.granted_group_id AND grp.status = 'active'
), reached(via_type, via_id, group_id) AS (
    -- UNION, not UNION ALL, so a cycle of includes ends.
    SELECT via_type, via_id, group_id FROM seeds
    UNION
    SELECT CASE reached.via_type WHEN 'direct' THEN 'group' ELSE reached.via_type END, reached.via_id, grp.id
    FROM reached
    JOIN group_grants edge ON edge.source_group_id = reached.group_id AND edge.ended_at IS NULL
    JOIN groups grp ON grp.id = edge.granted_group_id AND grp.status = 'active'
)
SELECT target.id, target.name, target.display_name, way.via_type, way.via_id,
    COALESCE(via_group.name, via_role.name), COALESCE(via_group.display_name, via_role.display_name)
FROM (SELECT DISTINCT via_type, via_id, group_id FROM reached
    WHERE NOT (via_type = 'group' AND via_id = group_id)) way
JOIN groups target ON target.id = way.group_id AND NOT target.self_service_password_reset
LEFT JOIN groups via_group ON way.via_type IN ('direct', 'group') AND via_group.id = way.via_id
LEFT JOIN roles via_role ON way.via_type = 'role' AND via_role.id = way.via_id
ORDER BY target.name, CASE way.via_type WHEN 'direct' THEN 0 WHEN 'group' THEN 1 ELSE 2 END, 6
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION grant_password_reset_blockers(uuid);
ALTER TABLE groups DROP COLUMN self_service_password_reset;
