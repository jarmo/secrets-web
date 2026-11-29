package user

import (
	"bytes"
	"errors"
)

var (
	ErrInvalidPasswordLength = errors.New("Password must be between 12 and 1024 bytes")
	ErrPasswordMismatch      = errors.New("Passwords do not match")
	ErrPasswordUnchanged     = errors.New("Choose a different password")
)

func ValidatePassword(password []byte) error {
	if len(password) < 12 || len(password) > 1024 {
		return ErrInvalidPasswordLength
	}
	return nil
}

// ValidatePasswordConfirmation checks a new password and its confirmation.
func ValidatePasswordConfirmation(password, confirmation []byte) error {
	if err := validateConfirmation(password, confirmation); err != nil {
		return err
	}
	return ValidatePassword(password)
}

// ValidatePasswordChange validates the new password without authenticating the current password.
func ValidatePasswordChange(currentPassword, newPassword, confirmation []byte) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	if err := validateConfirmation(newPassword, confirmation); err != nil {
		return err
	}
	return validatePasswordDifference(currentPassword, newPassword)
}

func validateConfirmation(password, confirmation []byte) error {
	if !bytes.Equal(password, confirmation) {
		return ErrPasswordMismatch
	}
	return nil
}

func validatePasswordDifference(currentPassword, newPassword []byte) error {
	if bytes.Equal(currentPassword, newPassword) {
		return ErrPasswordUnchanged
	}
	return nil
}
