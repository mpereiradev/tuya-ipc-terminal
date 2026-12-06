package rtsp

import (
	"os"
	"time"

	"tuya-ipc-terminal/pkg/core"
	"tuya-ipc-terminal/pkg/tuya"
)

// Tuya drops web sessions that go unused for too long and offers no refresh
// token, so each stored session is touched periodically. If one is lost
// anyway and TUYA_PASSWORD is set, the server logs in again by itself.
const sessionKeepaliveInterval = 30 * time.Minute

func (s *RTSPServer) sessionKeepaliveRoutine() {
	s.keepSessionsAlive()

	ticker := time.NewTicker(sessionKeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.keepSessionsAlive()
		}
	}
}

func (s *RTSPServer) keepSessionsAlive() {
	users, err := s.storageManager.ListUsers()
	if err != nil {
		core.Logger.Warn().Err(err).Msg("Session keepalive: failed to list users")
		return
	}

	for _, user := range users {
		if user.SessionData == nil || user.SessionData.LoginResult == nil {
			continue
		}

		host := user.SessionData.ServerHost

		client, err := tuya.NewSessionHTTPClient(user.SessionData)
		if err != nil {
			core.Logger.Warn().Err(err).Msgf("Session keepalive: failed to create client for %s", user.Email)
			continue
		}

		_, err = tuya.GetAppInfo(client, host)
		if err == nil {
			core.Logger.Debug().Msgf("Session keepalive: session for %s is valid", user.Email)
			continue
		}

		if !tuya.IsSessionLoss(err) {
			core.Logger.Warn().Err(err).Msgf("Session keepalive: check failed for %s, retrying later", user.Email)
			continue
		}

		password := os.Getenv("TUYA_PASSWORD")
		if password == "" {
			core.Logger.Error().Msgf("Session for %s expired; run 'auth refresh %s %s' or set TUYA_PASSWORD",
				user.Email, user.Region, user.Email)
			continue
		}

		session, err := tuya.LoginWithPassword(host, user.Region, user.Email, password,
			user.SessionData.LoginResult.PhoneCode)
		if err != nil {
			core.Logger.Error().Err(err).Msgf("Session for %s expired and automatic login failed", user.Email)
			continue
		}

		if err := s.storageManager.SaveUser(user.Region, user.Email, session); err != nil {
			core.Logger.Error().Err(err).Msgf("Failed to save renewed session for %s", user.Email)
			continue
		}

		core.Logger.Info().Msgf("Session for %s expired and was renewed with a new login", user.Email)
	}
}
