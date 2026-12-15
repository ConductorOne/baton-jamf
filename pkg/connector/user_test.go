package connector

import (
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
)

// TestUserResourceDisplayNameFallback pins the display-name ladder on directory
// users. Jamf's full_name is optional on a directory user and empty on every
// user the connector itself creates, since the create profile does not require
// one — so the username, which Jamf does require, is what keeps the resource
// from rendering nameless.
func TestUserResourceDisplayNameFallback(t *testing.T) {
	cases := []struct {
		name     string
		user     client.User
		wantName string
	}{
		{
			name:     "full name wins",
			user:     client.User{BaseType: client.BaseType{ID: 1, Name: "jappleseed"}, FullName: "John Appleseed", Email: "john@example.com"},
			wantName: "John Appleseed",
		},
		{
			name:     "no full name falls back to the username",
			user:     client.User{BaseType: client.BaseType{ID: 2, Name: "jappleseed"}, Email: "john@example.com"},
			wantName: "jappleseed",
		},
		{
			name:     "no full name and no username falls back to the email",
			user:     client.User{BaseType: client.BaseType{ID: 3}, Email: "john@example.com"},
			wantName: "john@example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := userResource(&tc.user, nil)
			if err != nil {
				t.Fatalf("userResource: %v", err)
			}
			if got.GetDisplayName() != tc.wantName {
				t.Errorf("display name: got %q, want %q", got.GetDisplayName(), tc.wantName)
			}
		})
	}
}

// TestUserResourceEmptyFullNameLeavesNameFieldsEmpty records that a directory
// user without a full name carries a display name but no first_name or
// last_name: SplitFullName splits the empty full_name, and the username that
// supplies the display name is never split into the profile. Reading those two
// empty fields as a missing display name is the misreading this pins against.
func TestUserResourceEmptyFullNameLeavesNameFieldsEmpty(t *testing.T) {
	got, err := userResource(&client.User{
		BaseType: client.BaseType{ID: 4, Name: "jappleseed"},
		Email:    "john@example.com",
	}, nil)
	if err != nil {
		t.Fatalf("userResource: %v", err)
	}
	if got.GetDisplayName() != "jappleseed" {
		t.Fatalf("display name: got %q, want %q", got.GetDisplayName(), "jappleseed")
	}

	profile := got.GetProfile().AsMap()
	for _, field := range []string{"first_name", "last_name"} {
		if value, _ := profile[field].(string); value != "" {
			t.Errorf("profile %s: got %q, want empty", field, value)
		}
	}
	if value, _ := profile[profileFieldFullName].(string); value != "" {
		t.Errorf("profile %s: got %q, want empty", profileFieldFullName, value)
	}
}

// TestUserAccountResourceDisplayNameFallback pins the console-account ladder,
// which has two tiers rather than three: a Jamf console account cannot exist
// without a username, so there is no email tier to fall through to.
func TestUserAccountResourceDisplayNameFallback(t *testing.T) {
	cases := []struct {
		name     string
		account  client.UserAccount
		wantName string
	}{
		{
			name:     "full name wins",
			account:  client.UserAccount{BaseType: client.BaseType{ID: 1, Name: "jappleseed"}, FullName: "John Appleseed", Email: "john@example.com"},
			wantName: "John Appleseed",
		},
		{
			name:     "no full name falls back to the username",
			account:  client.UserAccount{BaseType: client.BaseType{ID: 2, Name: "jappleseed"}, Email: "john@example.com"},
			wantName: "jappleseed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := userAccountResource(&tc.account, nil)
			if err != nil {
				t.Fatalf("userAccountResource: %v", err)
			}
			if got.GetDisplayName() != tc.wantName {
				t.Errorf("display name: got %q, want %q", got.GetDisplayName(), tc.wantName)
			}
		})
	}
}
