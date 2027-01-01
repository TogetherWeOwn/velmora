const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const s3Operations = new Set([
  "unrouted", "PreflightRequest", "Admin", "ListBuckets", "CreateBucket", "DeleteBucket",
  "HeadBucket", "GetBucketLocation", "BucketCors", "BucketVersioning", "ListObjectVersions",
  "ListObjects", "ListObjectsV2", "DeleteObjects", "ListMultipartUploads", "PutObject",
  "GetObject", "HeadObject", "DeleteObject", "CreateMultipartUpload", "UploadPart",
  "CompleteMultipartUpload", "AbortMultipartUpload", "ListParts", "NotImplemented",
  "CopyObject", "UploadPartCopy", "FanoutSubrange",
]);
const consoleOperations = new Set([
  "denied", "unmatched", "asset", "session", "list-buckets", "create-bucket", "list",
  "download", "head", "info", "put", "folder", "create-upload", "upload-part",
  "list-parts", "complete-upload", "abort-upload", "list-uploads", "move", "delete", "status",
]);
const consoleS3Operations = new Set([
  "list-buckets", "list", "head", "get", "put", "create-upload", "upload-part",
  "list-parts", "list-uploads", "complete-upload", "abort-upload", "copy", "delete-object",
  "delete-objects", "create-bucket", "grant", "object-state", "status",
]);

export const relayUrl = "https://telemetry.internal/v1/console";
export const maxConsoleCalls = 100; // The console's largest pagination limit.
export const maxConsoleBytes = 16 * 1024;
export const maxLatencyMs = 300_000;
const outcomes = ["exception", "response", "response", "response", "rejected", "failed"];

export function outcomeFor(statusClass) {
  return outcomes[statusClass];
}

function exact(input, fields) {
  return input !== null && typeof input === "object" &&
    Object.getPrototypeOf(input) === Object.prototype &&
    Object.keys(input).length === fields.length && fields.every((field) => Object.hasOwn(input, field));
}

function integer(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function generatedId(value) {
  return typeof value === "string" && value.length === 36 && uuid.test(value);
}

export function s3Observation(input) {
  if (!exact(input, ["operation", "status", "latencyMs", "correlationId"])) return null;
  const { operation, status, latencyMs, correlationId } = input;
  if (!s3Operations.has(operation) || !integer(status, 100, 599) ||
      !integer(latencyMs, 0, maxLatencyMs) || !generatedId(correlationId)) return null;
  return { operation, status, latencyMs, correlationId };
}

function consoleTiming(input, operations) {
  if (!exact(input, ["operation", "statusClass", "outcome", "latencyMs"])) return null;
  const { operation, statusClass, outcome, latencyMs } = input;
  if (!operations.has(operation) || !integer(statusClass, 0, 5) ||
      outcome !== outcomeFor(statusClass) || !integer(latencyMs, 0, maxLatencyMs) ||
      latencyMs % 10 !== 0) return null;
  return { operation, statusClass, outcome, latencyMs };
}

export function consoleObservation(input) {
  if (!exact(input, ["correlationId", "inbound", "calls"])) return null;
  const { correlationId, inbound, calls } = input;
  if (!generatedId(correlationId) || !Array.isArray(calls) || calls.length > maxConsoleCalls) return null;
  const request = consoleTiming(inbound, consoleOperations);
  if (!request) return null;
  const subrequests = [];
  for (const call of calls) {
    const safe = consoleTiming(call, consoleS3Operations);
    if (!safe) return null;
    subrequests.push(safe);
  }
  return { correlationId, inbound: request, calls: subrequests };
}
