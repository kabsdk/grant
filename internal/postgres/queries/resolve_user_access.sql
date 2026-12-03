WITH RECURSIVE
active_user AS (
    SELECT id, username
    FROM users
    WHERE id = $1 AND status = 'active'
),
role_best(id, name, path, path_types, depth, direct) AS (
    SELECT r.id,
           r.name,
           ARRAY[u.username, r.name]::text[],
           ARRAY['user', 'role']::text[],
           0,
           true
    FROM active_user u
    JOIN role_holders holder
      ON holder.user_id = u.id
    JOIN roles r
      ON r.id = holder.role_id AND r.status = 'active'
),
group_seeds(id, name, path, path_types, visited, depth, direct) AS (
    SELECT g.id,
           g.name,
           ARRAY[u.username, g.name]::text[],
           ARRAY['user', 'group']::text[],
           ARRAY[g.id]::uuid[],
           0,
           true
    FROM active_user u
    JOIN user_group_memberships membership
      ON membership.user_id = u.id AND membership.ended_at IS NULL
    JOIN groups g
      ON g.id = membership.group_id AND g.status = 'active'

    UNION ALL

    SELECT g.id,
           g.name,
           role_best.path || g.name,
           role_best.path_types || 'group'::text,
           ARRAY[g.id]::uuid[],
           role_best.depth + 1,
           false
    FROM role_best
    JOIN role_group_grants role_group
      ON role_group.source_role_id = role_best.id
     AND role_group.ended_at IS NULL
    JOIN groups g
      ON g.id = role_group.granted_group_id AND g.status = 'active'
),
group_paths(id, name, path, path_types, visited, depth, direct) AS (
    SELECT id, name, path, path_types, visited, depth, direct
    FROM group_seeds

    UNION ALL

    SELECT target.id,
           target.name,
           group_paths.path || target.name,
           group_paths.path_types || 'group'::text,
           group_paths.visited || target.id,
           group_paths.depth + 1,
           false
    FROM group_paths
    JOIN group_grants grant_edge
      ON grant_edge.source_group_id = group_paths.id
     AND grant_edge.ended_at IS NULL
    JOIN groups target
      ON target.id = grant_edge.granted_group_id
     AND target.status = 'active'
    WHERE NOT target.id = ANY(group_paths.visited)
),
group_best AS (
    SELECT DISTINCT ON (id) id, name, path, path_types, depth, direct
    FROM group_paths
    ORDER BY id, depth, array_to_string(path, E'\\x1f')
),
resolved(kind, id, name, direct, path, path_types) AS (
    SELECT 'role', id::text, name, direct, path, path_types
    FROM role_best
    UNION ALL
    SELECT 'group', id::text, name, direct, path, path_types
    FROM group_best
)
SELECT kind, id, name, direct, path, path_types
FROM resolved
WHERE ($2::text = '' OR kind = $2) AND name > $3
ORDER BY kind, name
LIMIT $4;
