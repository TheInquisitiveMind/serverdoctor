package app

import (
	"context"

	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Call runs a tool by name with raw JSON arguments. It is the single entry
// point used by the MCP adapter and by "serverdoctor call", so both go
// through the same decoding, validation and policy.
func (a *App) Call(ctx context.Context, tool string, args []byte) (any, error) {
	switch tool {
	case ToolSystemInfo:
		return call(ctx, a, tool, args, a.SystemInfo)
	case ToolSystemHealth:
		return call(ctx, a, tool, args, a.SystemHealth)
	case ToolCPUStats:
		return call(ctx, a, tool, args, a.CPUStats)
	case ToolMemoryStats:
		return call(ctx, a, tool, args, a.MemoryStats)
	case ToolDiskStats:
		return call(ctx, a, tool, args, a.DiskStats)
	case ToolTopProcesses:
		return call(ctx, a, tool, args, a.TopProcesses)
	case ToolListServices:
		return call(ctx, a, tool, args, a.ListServices)
	case ToolServiceStat:
		return call(ctx, a, tool, args, a.ServiceStatus)
	case ToolServiceLogs:
		return call(ctx, a, tool, args, a.ServiceLogs)
	}
	err := model.Errorf(model.CodeInvalidArgument, "unknown tool")
	a.auditRejected(ctx, "unknown", err)
	return nil, err
}

func call[I any, O any](ctx context.Context, a *App, tool string, args []byte, fn func(context.Context, I) (O, error)) (any, error) {
	var in I
	if err := DecodeArgs(args, &in); err != nil {
		return nil, a.guard(ctx, tool, err)
	}
	out, err := fn(ctx, in)
	if err != nil {
		return nil, err
	}
	return out, nil
}
