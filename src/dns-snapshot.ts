import type { DomainSnapshot, SnapshotDiff } from "./types";
import { stableStringify } from "./utils";

function arrayDiff(before: string[], after: string[]): { added: string[]; removed: string[] } {
  const beforeSet = new Set(before);
  const afterSet = new Set(after);

  const added = after.filter((item) => !beforeSet.has(item));
  const removed = before.filter((item) => !afterSet.has(item));

  return {
    added: Array.from(new Set(added)).sort(),
    removed: Array.from(new Set(removed)).sort()
  };
}

export function diffSnapshots(previous: DomainSnapshot, current: DomainSnapshot): SnapshotDiff {
  const allTypes = Array.from(new Set([...Object.keys(previous.records), ...Object.keys(current.records)])).sort();
  const added: Record<string, string[]> = {};
  const removed: Record<string, string[]> = {};
  const changedTypes: string[] = [];

  for (const type of allTypes) {
    const before = previous.records[type] || [];
    const after = current.records[type] || [];
    const delta = arrayDiff(before, after);

    if (delta.added.length > 0 || delta.removed.length > 0) {
      changedTypes.push(type);
      if (delta.added.length > 0) {
        added[type] = delta.added;
      }
      if (delta.removed.length > 0) {
        removed[type] = delta.removed;
      }
    }
  }

  const nsDelta = arrayDiff(previous.nameservers, current.nameservers);
  const nameserverChanged = nsDelta.added.length > 0 || nsDelta.removed.length > 0;

  if (nsDelta.added.length > 0) {
    added.NS = Array.from(new Set([...(added.NS || []), ...nsDelta.added])).sort();
  }
  if (nsDelta.removed.length > 0) {
    removed.NS = Array.from(new Set([...(removed.NS || []), ...nsDelta.removed])).sort();
  }
  if (nameserverChanged && !changedTypes.includes("NS")) {
    changedTypes.push("NS");
    changedTypes.sort();
  }

  return {
    nameserverChanged,
    changedTypes,
    added,
    removed
  };
}

export function hashSnapshot(snapshot: DomainSnapshot): string {
  const normalizedRecords: Record<string, string[]> = {};
  for (const type of Object.keys(snapshot.records).sort()) {
    const values = snapshot.records[type] || [];
    normalizedRecords[type] = Array.from(new Set(values)).sort();
  }

  return stableStringify({
    schemaVersion: snapshot.schemaVersion || 1,
    domain: snapshot.domain.toLowerCase(),
    nameservers: Array.from(new Set(snapshot.nameservers)).sort(),
    records: normalizedRecords
  });
}

export function summarizeDiff(diff: SnapshotDiff): string {
  if (diff.changedTypes.length === 0) {
    return "No DNS changes detected";
  }

  const typeSummary = diff.changedTypes.join(", ");
  const nsNote = diff.nameserverChanged ? " (authoritative NS changed)" : "";
  return `Changed record types: ${typeSummary}${nsNote}`;
}

