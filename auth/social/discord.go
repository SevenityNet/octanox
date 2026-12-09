package social

import (
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/oauth2"
)

const (
	discordAuthURL     = "https://discord.com/api/oauth2/authorize"
	discordTokenURL    = "https://discord.com/api/oauth2/token"
	discordUserInfoURL = "https://discord.com/api/users/@me"
)

type discordUserResponse struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Discriminator string `json:"discriminator"`
	Email         string `json:"email"`
}

// DiscordPreset returns a ProviderConfig for Discord OAuth2 login or linking.
func DiscordPreset(clientID, clientSecret, redirectURL string) ProviderConfig {
	return ProviderConfig{
		Name: "discord",
		OAuth2: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"identify"},
			Endpoint: oauth2.Endpoint{
				AuthURL:  discordAuthURL,
				TokenURL: discordTokenURL,
			},
		},
		UserInfoURL:      discordUserInfoURL,
		ParseUserInfo:    parseDiscordUserInfo,
		HTTPTimeout:      defaultHTTPTimeout,
		MaxUserInfoBytes: defaultMaxUserInfo,
	}
}

func parseDiscordUserInfo(body []byte) (*ExternalIdentity, error) {
	var user discordUserResponse
	if err := json.Unmarshal(body, &user); err != nil {
		return nil, err
	}
	if strings.TrimSpace(user.ID) == "" {
		return nil, errors.New("social: discord user id is empty")
	}
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)
	return &ExternalIdentity{
		Subject:  user.ID,
		Username: user.Username,
		Email:    user.Email,
		Raw:      raw,
	}, nil
}
