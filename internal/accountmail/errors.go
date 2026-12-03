// Package accountmail owns private, purpose-bound mail work. No
// public command can select a recipient, template, SMTP server or message body.
package accountmail

import "errors"

var ErrConfiguration = errors.New("invalid private account mail configuration")
var ErrPayload = errors.New("invalid account payload")
var ErrQueueFull = errors.New("account mail queue full")
