package tuya

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

func NewSessionHTTPClient(session *SessionData) (*http.Client, error) {
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, err
	}

	if session != nil && len(session.Cookies) > 0 {
		serverURL, _ := url.Parse(fmt.Sprintf("https://%s", session.ServerHost))

		var httpCookies []*http.Cookie
		for _, cookie := range session.Cookies {
			httpCookies = append(httpCookies, &http.Cookie{
				Name:     cookie.Name,
				Value:    cookie.Value,
				Domain:   cookie.Domain,
				Path:     cookie.Path,
				Expires:  cookie.Expires,
				Secure:   cookie.Secure,
				HttpOnly: cookie.HttpOnly,
			})
		}

		jar.SetCookies(serverURL, httpCookies)
	}

	return &http.Client{Timeout: 30 * time.Second, Jar: jar}, nil
}

// LoginWithPassword performs a full email/password login and returns a
// session ready to be stored. countryCode is the phone country code the
// account was registered with (e.g. "55"), or a region continent code.
func LoginWithPassword(serverHost, regionName, email, password, countryCode string) (*SessionData, error) {
	client, err := NewSessionHTTPClient(nil)
	if err != nil {
		return nil, err
	}

	loginResult, err := PasswordLogin(client, serverHost, email, password, countryCode)
	if err != nil {
		return nil, err
	}

	serverURL, _ := url.Parse(fmt.Sprintf("https://%s", serverHost))

	var cookies []*Cookie
	for _, c := range client.Jar.Cookies(serverURL) {
		cookies = append(cookies, &Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Expires:  c.Expires,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
		})
	}

	return &SessionData{
		LoginResult:   loginResult,
		Cookies:       cookies,
		LastValidated: time.Now(),
		ServerHost:    serverHost,
		Region:        regionName,
		UserEmail:     loginResult.Email,
	}, nil
}

// IsSessionLoss reports whether err means the server dropped the login, as
// opposed to a network or transient failure.
func IsSessionLoss(err error) bool {
	return err != nil && strings.Contains(err.Error(), "USER_SESSION_LOSS")
}
