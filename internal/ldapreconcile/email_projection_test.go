package ldapreconcile

import (
	"context"
	"errors"
	"testing"
)

type rejectingEmailDirectory struct{ *fakeDirectory }

func (d rejectingEmailDirectory) ModifyEntry(context.Context, string, []string, map[string][]string) error {
	return errors.New("private directory diagnostic")
}

func TestPerPersonEmailProjectionUsesActualWriteOrObservation(t *testing.T) {
	for _, scenario := range []string{"create", "create_failed", "observe", "modify", "modify_failed", "other_profile_failed", "dry_run"} {
		t.Run(scenario, func(t *testing.T) {
			user := person("alice", 30001)
			user.ID = "immutable-person"
			user.EmailVersion = 4
			user.Email = "accepted@example.test"
			desired := DesiredState{Users: []DesiredUser{user}, Groups: []DesiredGroup{{Name: PrimaryGroup, GIDNumber: primaryGID}}}
			fake := newFakeDirectory()
			var directory Directory = fake
			config := testConfig()
			want := "applied"
			switch scenario {
			case "create_failed":
				fake.failAdd[userDN("alice")] = true
				want = "failed"
			case "observe":
				current := observedPerson("alice", 30001)
				current.Attributes["mail"] = []string{user.Email}
				fake.users["alice"] = current
			case "modify", "modify_failed", "other_profile_failed":
				current := observedPerson("alice", 30001)
				current.Attributes["mail"] = []string{"old@example.test"}
				if scenario == "other_profile_failed" {
					current.Attributes["mail"] = []string{user.Email}
					current.Attributes["cn"] = []string{"Old name"}
				}
				fake.users["alice"] = current
				if scenario == "modify_failed" || scenario == "other_profile_failed" {
					directory = rejectingEmailDirectory{fake}
				}
				if scenario == "modify_failed" {
					want = "failed"
				}
			case "dry_run":
				want = "pending"
			}
			result, err := Reconcile(context.Background(), config, desired, directory, scenario == "dry_run")
			if err != nil || len(result.EmailProjections) != 1 {
				t.Fatal("missing per-person observation", err)
			}
			observation := result.EmailProjections[0]
			if observation.UserID != user.ID || observation.EmailVersion != 4 || observation.State != want {
				t.Fatalf("wrong observation: %+v", observation)
			}
			if want == "failed" && observation.Error != "directory_rejected" || want != "failed" && observation.Error != "none" {
				t.Fatal("raw directory error leaked")
			}
		})
	}
}
