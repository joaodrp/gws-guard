package core

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// UpstreamCaller invokes a tool on an upstream Google Workspace MCP server
// (or a future gwscli / REST adapter) for a given account.
type UpstreamCaller interface {
	CallTool(ctx context.Context, account, tool string, args map[string]any) (map[string]any, error)
}

// AttachmentFetcher fetches raw attachment bytes for a verified non-quarantined message.
type AttachmentFetcher interface {
	FetchAttachment(ctx context.Context, account, messageID, attachmentID string, maxBytes int64) ([]byte, error)
}

// ServiceGuard is the plugin interface implemented by each Google Workspace service
// (gmail, calendar, and future drive/docs/tasks modules).
type ServiceGuard interface {
	Name() string
	RegisterTools(s *mcp.Server)
}
