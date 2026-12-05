package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"grant/internal/application"
)

func etag(kind string, revision int64) string { return fmt.Sprintf(`"%s-%d"`, kind, revision) }

func conditionalNotModified(w http.ResponseWriter, r *http.Request, value string) bool {
	w.Header().Set("ETag", value)
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == value {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	return false
}

func requireIfMatch(w http.ResponseWriter, r *http.Request, kind string) (int64, bool) {
	value := r.Header.Get("If-Match")
	if value == "" {
		writeProblem(w, r, http.StatusPreconditionRequired, "if-match-required", "Precondition required", "PATCH requires the current resource ETag in If-Match.", nil)
		return 0, false
	}
	prefix := `"` + kind + `-`
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, `"`) || strings.Contains(value, ",") {
		writeProblem(w, r, http.StatusBadRequest, "invalid-if-match", "Invalid If-Match", "If-Match must contain one strong ETag returned for this resource.", nil)
		return 0, false
	}
	revision, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(value, prefix), `"`), 10, 64)
	if err != nil || revision < 1 {
		writeProblem(w, r, http.StatusBadRequest, "invalid-if-match", "Invalid If-Match", "If-Match must contain one strong ETag returned for this resource.", nil)
		return 0, false
	}
	return revision, true
}

func requireNoQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid-query", "Invalid query", "This endpoint does not define query parameters.", nil)
		return false
	}
	return true
}

func requireEmptyBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		writeProblem(w, r, http.StatusBadRequest, "request-body-not-allowed", "Request body not allowed", "This link operation is fully identified by its URI and does not accept a request body.", nil)
		return false
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, expectedMediaType string, value any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != expectedMediaType {
		writeProblem(w, r, http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type", "Content-Type must be "+expectedMediaType+".", nil)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "content-too-large", "Content too large", "The request body exceeds 65536 bytes.", nil)
			return false
		}
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			field := strings.Trim(err.Error()[len("json: unknown field "):], `"`)
			writeProblem(w, r, http.StatusUnprocessableEntity, "unknown-field", "Unknown field", "The request contains an unsupported field.", []fieldProblem{{Code: "unknown-field", Pointer: "/" + field, Detail: "This field is not defined for the resource."}})
			return false
		}
		writeProblem(w, r, http.StatusBadRequest, "invalid-json", "Invalid JSON", "The request body is not one valid JSON object.", nil)
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "content-too-large", "Content too large", "The request body exceeds 65536 bytes.", nil)
		} else {
			writeProblem(w, r, http.StatusBadRequest, "invalid-json", "Invalid JSON", "The request body must contain exactly one JSON object.", nil)
		}
		return false
	}
	return true
}

type fieldProblem struct {
	Code    string `json:"code"`
	Pointer string `json:"pointer"`
	Detail  string `json:"detail"`
}
type problem struct {
	Type     string         `json:"type"`
	Title    string         `json:"title"`
	Status   int            `json:"status"`
	Detail   string         `json:"detail"`
	Instance string         `json:"instance"`
	Errors   []fieldProblem `json:"errors,omitempty"`
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, title, detail string, fields []fieldProblem) {
	w.Header().Set("Content-Type", problemMediaType+"; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(problem{Type: "https://grant.example/problems/" + code, Title: title, Status: status, Detail: detail, Instance: r.URL.RequestURI(), Errors: fields}); err != nil {
		log.Printf("encode API problem: %v", err)
	}
}

func (a *API) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var appErr *application.AppError
	if !errors.As(err, &appErr) {
		log.Printf("API error: %v", err)
		writeProblem(w, r, http.StatusInternalServerError, "internal-error", "Internal server error", "An internal error prevented the request.", nil)
		return
	}
	status, code, title := http.StatusConflict, "state-conflict", "State conflict"
	var fields []fieldProblem
	switch appErr.Kind {
	case application.KindValidation:
		status, code, title = http.StatusUnprocessableEntity, "invalid-field", "Request validation failed"
		if appErr.Field != "" {
			fields = []fieldProblem{{Code: "invalid-value", Pointer: "/" + appErr.Field, Detail: appErr.Message}}
		}
	case application.KindNotFound:
		status, code, title = http.StatusNotFound, "not-found", "Resource not found"
	case application.KindDuplicate:
		status, code, title = http.StatusConflict, "name-conflict", "Name conflict"
	case application.KindConflict:
		status, code, title = http.StatusConflict, "state-conflict", "State conflict"
	case application.KindCycle:
		status, code, title = http.StatusConflict, "graph-cycle", "Graph cycle"
	case application.KindImmutable:
		status, code, title = http.StatusConflict, "immutable-resource", "Immutable resource"
	case application.KindPrecondition:
		status, code, title = http.StatusPreconditionFailed, "precondition-failed", "Precondition failed"
	case application.KindIdempotencyReused:
		status, code, title = http.StatusUnprocessableEntity, "idempotency-key-reused", "Idempotency key reused"
	case application.KindIdempotencyInProgress:
		status, code, title = http.StatusConflict, "idempotency-request-in-progress", "Request in progress"
	case application.KindUnauthorized:
		w.Header().Set("WWW-Authenticate", `Bearer realm="grant"`)
		status, code, title = http.StatusUnauthorized, "authentication-required", "Authentication required"
	case application.KindForbidden:
		status, code, title = http.StatusForbidden, "insufficient-authority", "Forbidden"
	case application.KindGoverned:
		status, code, title = http.StatusConflict, "request-required", "Access request required"
	case application.KindUnavailable:
		status, code, title = http.StatusServiceUnavailable, "unavailable", "Unavailable"
	case application.KindRateLimited:
		w.Header().Set("Retry-After", "3600")
		status, code, title = http.StatusTooManyRequests, "rate-limited", "Too many requests"
	}
	writeProblem(w, r, status, code, title, appErr.Message, fields)
}
