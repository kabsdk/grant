package postgres

import (
	"embed"
	"fmt"
)

//go:embed queries/*.sql
var queryFiles embed.FS

func ResolveUserAccessQuery() string { return mustQuery("queries/resolve_user_access.sql") }

func mustQuery(name string) string {
	query, err := queryFiles.ReadFile(name)
	if err != nil {
		panic(fmt.Sprintf("embedded PostgreSQL query %s: %v", name, err))
	}
	return string(query)
}
