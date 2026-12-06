// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Zero-host pure schema validation and profile dependency closure resolver for components.manifest.json.

export const COMPONENTS_MANIFEST_VERSION = 1;
export const COMPONENT_LAYERS = Object.freeze(['core', 'provider', 'extension']);
export const COMPONENT_KINDS = Object.freeze(['library', 'root-plugin', 'extension-plugin']);
export const OFFICIAL_PROFILES = Object.freeze(['local-core', 'desktop', 'remote', 'full']);

const COMPONENT_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const PACKAGE_NAME_RE = /^@loomward\/[a-z][a-z0-9-]{1,47}$/;
const VALID_LAYERS = new Set(COMPONENT_LAYERS);
const VALID_KINDS = new Set(COMPONENT_KINDS);
const VALID_BOUNDARIES = new Set(['in-process-root', 'out-of-process']);
const MANDATORY_CORE_IDS = Object.freeze(['shared', 'kernel', 'host']);

function assertSafeRelativePath(value, label) {
  if (typeof value !== 'string' || !value.length || value.length > 256) {
    throw new TypeError(`${label} must be a non-empty relative path string.`);
  }
  if (
    value.startsWith('/')
    || value.includes('\\')
    || value.includes('\0')
    || /^[A-Za-z]:/.test(value)
  ) {
    throw new TypeError(`${label} must be a normalized POSIX relative path without drive letters.`);
  }
  const segments = value.split('/');
  if (segments.some(seg => !seg || seg === '.' || seg === '..')) {
    throw new TypeError(`${label} contains unsafe path segments: ${value}`);
  }
  return value;
}

function normalizeStringArray(values, label, itemValidator = null) {
  if (!Array.isArray(values)) {
    throw new TypeError(`${label} must be an array.`);
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < values.length; i++) {
    const val = itemValidator ? itemValidator(values[i], `${label}[${i}]`) : values[i];
    if (typeof val !== 'string' || !val.length) {
      throw new TypeError(`${label}[${i}] must be a non-empty string.`);
    }
    if (!seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  }
  return Object.freeze(out);
}

function detectCycleAndStarDependencies(byId) {
  const visiting = new Set();
  const visited = new Set();

  function visit(id, trail) {
    if (visited.has(id)) return;
    if (visiting.has(id)) {
      throw new Error(`Circular dependency in components manifest: ${[...trail, id].join(' -> ')}`);
    }
    visiting.add(id);
    const comp = byId.get(id);
    for (const depId of comp.dependsOn) {
      const dep = byId.get(depId);
      if (!dep) {
        throw new Error(`Component "${id}" depends on unknown component "${depId}".`);
      }
      if (comp.layer === 'core' && dep.layer !== 'core') {
        throw new Error(`Core component "${id}" cannot depend on ${dep.layer} component "${depId}".`);
      }
      if (comp.layer === 'provider' && dep.layer === 'extension') {
        throw new Error(`Provider component "${id}" cannot depend on extension component "${depId}".`);
      }
      if (comp.layer === 'extension' && dep.layer === 'extension') {
        throw new Error(`Extension component "${id}" cannot depend on peer extension "${depId}".`);
      }
      if (comp.kind === 'extension-plugin' && dep.layer !== 'core') {
        throw new Error(`Extension plugin "${id}" must depend only on core contracts, not "${depId}" (${dep.layer}).`);
      }
      visit(depId, [...trail, id]);
    }
    visiting.delete(id);
    visited.add(id);
  }

  for (const id of byId.keys()) {
    visit(id, []);
  }
}

export function validateComponentsManifest(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('Components manifest must be a plain object.');
  }
  if (raw.schemaVersion !== COMPONENTS_MANIFEST_VERSION) {
    throw new TypeError(`Unsupported components manifest schemaVersion: ${String(raw.schemaVersion)}`);
  }
  if (!Array.isArray(raw.components) || raw.components.length === 0) {
    throw new TypeError('Components manifest must declare a non-empty components array.');
  }

  const normalizedComponents = [];
  const byId = new Map();

  for (let i = 0; i < raw.components.length; i++) {
    const entry = raw.components[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new TypeError(`components[${i}] must be a plain object.`);
    }
    const id = entry.id;
    if (typeof id !== 'string' || !COMPONENT_ID_RE.test(id)) {
      throw new TypeError(`Invalid component id: ${String(id)}`);
    }
    if (byId.has(id)) {
      throw new TypeError(`Duplicate component id in manifest: ${id}`);
    }
    if (!VALID_LAYERS.has(entry.layer)) {
      throw new TypeError(`Component "${id}" has invalid layer: ${String(entry.layer)}`);
    }
    if (!VALID_KINDS.has(entry.kind)) {
      throw new TypeError(`Component "${id}" has invalid kind: ${String(entry.kind)}`);
    }
    if (typeof entry.packageName !== 'string' || !PACKAGE_NAME_RE.test(entry.packageName)) {
      throw new TypeError(`Component "${id}" has invalid packageName: ${String(entry.packageName)}`);
    }
    const packageDir = assertSafeRelativePath(entry.packageDir, `components[${id}].packageDir`);
    if (typeof entry.mandatory !== 'boolean') {
      throw new TypeError(`Component "${id}" requires boolean mandatory flag.`);
    }
    if (entry.mandatory && entry.layer !== 'core') {
      throw new TypeError(`Only core-layer components may set mandatory=true ("${id}").`);
    }
    if (!VALID_BOUNDARIES.has(entry.executionBoundary)) {
      throw new TypeError(`Component "${id}" has invalid executionBoundary: ${String(entry.executionBoundary)}`);
    }
    if (entry.kind === 'extension-plugin' && entry.executionBoundary !== 'out-of-process') {
      throw new TypeError(`Extension plugin "${id}" must declare executionBoundary="out-of-process".`);
    }

    let contractPath = null;
    let entryPath = null;
    if (entry.kind === 'root-plugin' || entry.kind === 'extension-plugin') {
      contractPath = assertSafeRelativePath(entry.contractPath, `components[${id}].contractPath`);
      entryPath = assertSafeRelativePath(entry.entryPath, `components[${id}].entryPath`);
    }

    const dependsOn = normalizeStringArray(entry.dependsOn ?? [], `components[${id}].dependsOn`);
    const runtimePaths = normalizeStringArray(
      entry.runtimePaths ?? [packageDir],
      `components[${id}].runtimePaths`,
      assertSafeRelativePath,
    );
    const stateConfigFiles = normalizeStringArray(
      entry.stateConfigFiles ?? [],
      `components[${id}].stateConfigFiles`,
      assertSafeRelativePath,
    );
    const defaultInspectMandatory = entry.defaultInspectMandatory === true;
    const description = typeof entry.description === 'string' ? entry.description : '';

    const normalized = Object.freeze({
      id,
      layer: entry.layer,
      kind: entry.kind,
      packageName: entry.packageName,
      packageDir,
      mandatory: entry.mandatory,
      executionBoundary: entry.executionBoundary,
      contractPath,
      entryPath,
      dependsOn,
      runtimePaths,
      stateConfigFiles,
      defaultInspectMandatory,
      description,
    });
    byId.set(id, normalized);
    normalizedComponents.push(normalized);
  }

  for (const coreId of MANDATORY_CORE_IDS) {
    const comp = byId.get(coreId);
    if (!comp || comp.layer !== 'core' || !comp.mandatory) {
      throw new Error(`Components manifest must include mandatory core component "${coreId}".`);
    }
  }

  detectCycleAndStarDependencies(byId);

  if (!raw.profiles || typeof raw.profiles !== 'object' || Array.isArray(raw.profiles)) {
    throw new TypeError('Components manifest must define a profiles object.');
  }

  const normalizedProfiles = {};
  for (const [profileName, profileDef] of Object.entries(raw.profiles)) {
    if (!COMPONENT_ID_RE.test(profileName)) {
      throw new TypeError(`Invalid profile name: ${profileName}`);
    }
    if (!profileDef || typeof profileDef !== 'object' || Array.isArray(profileDef)) {
      throw new TypeError(`Profile "${profileName}" must be a plain object.`);
    }
    const declared = normalizeStringArray(profileDef.components, `profiles.${profileName}.components`);
    for (const cid of declared) {
      if (!byId.has(cid)) {
        throw new Error(`Profile "${profileName}" references unknown component "${cid}".`);
      }
    }
    const mandatoryInspectors = normalizeStringArray(
      profileDef.mandatoryInspectors ?? [],
      `profiles.${profileName}.mandatoryInspectors`,
    );
    for (const inspId of mandatoryInspectors) {
      const comp = byId.get(inspId);
      if (!comp || comp.kind !== 'extension-plugin') {
        throw new Error(`Profile "${profileName}" mandatoryInspector "${inspId}" must be a declared extension-plugin.`);
      }
    }
    const description = typeof profileDef.description === 'string' ? profileDef.description.trim() : '';
    if (!description) {
      throw new TypeError(`Profile "${profileName}" requires a non-empty description.`);
    }
    normalizedProfiles[profileName] = Object.freeze({
      name: profileName,
      description,
      components: declared,
      mandatoryInspectors,
    });
  }

  for (const officialProfile of OFFICIAL_PROFILES) {
    if (!Object.hasOwn(normalizedProfiles, officialProfile)) {
      throw new Error(`Components manifest is missing official profile "${officialProfile}".`);
    }
  }

  return Object.freeze({
    schemaVersion: COMPONENTS_MANIFEST_VERSION,
    components: Object.freeze(normalizedComponents),
    byId: Object.freeze(Object.fromEntries(byId)),
    profiles: Object.freeze(normalizedProfiles),
  });
}

export function resolveProfileClosure(manifest, { profile = null, componentIds = null } = {}) {
  const validated = validateComponentsManifest(manifest);
  const selected = new Set();
  let mandatoryInspectors = [];

  for (const comp of validated.components) {
    if (comp.mandatory) selected.add(comp.id);
  }

  if (profile !== null && profile !== undefined) {
    const profileEntry = validated.profiles[profile];
    if (!profileEntry) {
      throw new Error(`Unknown component profile: ${String(profile)}`);
    }
    for (const cid of profileEntry.components) selected.add(cid);
    mandatoryInspectors = [...profileEntry.mandatoryInspectors];
  }

  if (Array.isArray(componentIds)) {
    for (const cid of componentIds) {
      if (!Object.hasOwn(validated.byId, cid)) {
        throw new Error(`Unknown component id: ${String(cid)}`);
      }
      selected.add(cid);
    }
  } else if (componentIds !== null && componentIds !== undefined) {
    throw new TypeError('componentIds must be an array when provided.');
  }

  const resolved = new Set();
  function addWithDeps(id) {
    if (resolved.has(id)) return;
    const comp = validated.byId[id];
    if (!comp) throw new Error(`Unknown component id: ${id}`);
    for (const dep of comp.dependsOn) addWithDeps(dep);
    resolved.add(id);
  }

  for (const id of selected) addWithDeps(id);
  for (const inspId of mandatoryInspectors) addWithDeps(inspId);

  // Preserve manifest order first, then deterministic sort on IDs for consumers needing canonical lists.
  const components = validated.components.filter(comp => resolved.has(comp.id));
  const ids = components.map(comp => comp.id);
  const rootPlugins = components.filter(comp => comp.kind === 'root-plugin');
  const extensions = components.filter(comp => comp.kind === 'extension-plugin');
  const libraries = components.filter(comp => comp.kind === 'library');

  return Object.freeze({
    profile: profile ?? null,
    componentIds: Object.freeze(ids),
    components: Object.freeze(components),
    rootPlugins: Object.freeze(rootPlugins),
    extensions: Object.freeze(extensions),
    libraries: Object.freeze(libraries),
    mandatoryInspectors: Object.freeze([...new Set(mandatoryInspectors)]),
  });
}

export function getRootPluginSpecsForComponents(manifest, componentIds = null) {
  const validated = validateComponentsManifest(manifest);
  const allowed = componentIds === null ? null : new Set(componentIds);
  const out = [];
  for (const comp of validated.components) {
    if (comp.kind !== 'root-plugin') continue;
    if (allowed && !allowed.has(comp.id)) continue;
    out.push(Object.freeze({
      id: comp.id,
      contractPath: comp.contractPath,
      entryPath: comp.entryPath,
      packageDir: comp.packageDir,
      mandatory: comp.mandatory,
      layer: comp.layer,
    }));
  }
  return Object.freeze(out);
}

export function getExtensionSpecsForComponents(manifest, componentIds = null) {
  const validated = validateComponentsManifest(manifest);
  const allowed = componentIds === null ? null : new Set(componentIds);
  const out = [];
  for (const comp of validated.components) {
    if (comp.kind !== 'extension-plugin') continue;
    if (allowed && !allowed.has(comp.id)) continue;
    out.push(Object.freeze({
      id: comp.id,
      contractPath: comp.contractPath,
      entryPath: comp.entryPath,
      packageDir: comp.packageDir,
      mandatory: comp.mandatory,
      layer: comp.layer,
      stateConfigFiles: comp.stateConfigFiles,
      defaultInspectMandatory: comp.defaultInspectMandatory,
    }));
  }
  return Object.freeze(out);
}
