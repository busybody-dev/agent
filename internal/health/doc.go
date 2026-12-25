// Package health notices when the agent is stuck, and answers the healthcheck command. Only a stuck agent is
// unhealthy. A restart doesn't fix an unreachable hub, a rejected token or a failed decoy, and it loses the
// hits that are waiting.
package health
