// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import { createHash } from 'node:crypto';

const MAX_CANONICAL_DEPTH = 64;

export function canonical(value, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new RangeError('Canonical JSON nesting depth exceeded.');
  }
  if (value && typeof value === 'object' && typeof value.toJSON === 'function') {
    value = value.toJSON();
  }
  if (Array.isArray(value)) {
    return `[${Array.from(value, item => (item === undefined || typeof item === 'function' || typeof item === 'symbol' ? 'null' : canonical(item, depth + 1))).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value)
      .filter(key => value[key] !== undefined && typeof value[key] !== 'function' && typeof value[key] !== 'symbol')
      .sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonical(value[key], depth + 1)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}
export const digest = value => {
  if (value === undefined) throw new TypeError('Cannot digest undefined value.');
  return createHash('sha256').update(typeof value === 'string' ? value : canonical(value)).digest('hex');
};
