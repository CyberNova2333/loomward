// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import { FIRST_HEARTBEAT_GRACE_MS, HEARTBEAT_MAX_AGE_MS } from '../packages/shared/src/tool-protocol.mjs';

export function connectionLiveness(acceptedAt, heartbeatAt, now = Date.now()) {
  const validHeartbeat = Number.isFinite(heartbeatAt) && heartbeatAt >= acceptedAt && heartbeatAt <= now;
  const online = validHeartbeat && now - heartbeatAt < HEARTBEAT_MAX_AGE_MS;
  const reserved = online || (!validHeartbeat && Number.isFinite(acceptedAt) && acceptedAt <= now && now - acceptedAt < FIRST_HEARTBEAT_GRACE_MS);
  return { online, reserved, expiresAt: validHeartbeat ? heartbeatAt + HEARTBEAT_MAX_AGE_MS : acceptedAt + FIRST_HEARTBEAT_GRACE_MS };
}
