package ldapreconcile

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The sync count is how many runs have changed the directory. Grant keeps it
// in its database and, after each such run, writes it to the directory as a
// description value of the sign-in timing entry, Grant's own entry there. A
// directory whose count is ahead of the database's has changes the database
// doesn't, as after restoring an older backup: syncing from that database
// would undo them, so sync stops until a root owner agrees.
const syncCountPrefix = "Grant sync count: "

// descriptionReader is a directory that reads an entry's description.
// Directories that can't have no count, and sync never finds them ahead.
type descriptionReader interface {
	ReadDescription(ctx context.Context, dn string) ([]string, bool, error)
}

// readSyncCount returns the count Grant last wrote to the directory, and zero
// when there is none.
func readSyncCount(ctx context.Context, directory Directory, config Config) (int64, error) {
	reader, ok := directory.(descriptionReader)
	if !ok {
		return 0, nil
	}
	values, _, err := reader.ReadDescription(ctx, SignInTimingDN(config.UsersBaseDN))
	if err != nil {
		return 0, fmt.Errorf("read the sync count: %w", err)
	}
	for _, value := range values {
		if digits, ok := strings.CutPrefix(value, syncCountPrefix); ok {
			if count, err := strconv.ParseInt(digits, 10, 64); err == nil && count > 0 {
				return count, nil
			}
		}
	}
	return 0, nil
}

// writeSyncCount writes count to the sign-in timing entry, when the entry is
// Grant's.
func writeSyncCount(ctx context.Context, directory Directory, config Config, count int64) error {
	if _, ok := directory.(descriptionReader); !ok {
		return nil
	}
	dn := SignInTimingDN(config.UsersBaseDN)
	entry, exists, err := directory.ReadUser(ctx, dn)
	if err != nil {
		return fmt.Errorf("write the sync count: %w", err)
	}
	if !exists || !isSignInTimingEntry(entry) {
		return fmt.Errorf("write the sync count: the sign-in timing entry %s is missing or isn't Grant's", dn)
	}
	description := append(slices.Clone(signInTimingAttributes()["description"]), syncCountPrefix+strconv.FormatInt(count, 10))
	if err := directory.ModifyEntry(ctx, dn, nil, map[string][]string{"description": description}); err != nil {
		return fmt.Errorf("write the sync count to %s: %w", dn, err)
	}
	return nil
}
