/**
 * errors: one answer shape for every KUP system (API-CONTRACT v1, section "Errors").
 *
 *   { "success": false, "error": { "code": "ERR-...", "message": "...", "details": [{ "field", "message" }] } }
 *
 * Routes answer the failures they expect with `ApiError` (or `sendError`). `errorHandler` is the last stop: it turns
 * a database constraint, a malformed body or an error that declared its own 4xx into a typed answer, and everything
 * else into `500 ERR-INTERNAL` whose message never carries the cause (the cause goes to the log).
 *
 * The text is fixed here, never copied from the error, so a driver message cannot leak a table name, a query or a value.
 * The mapping of constraint codes follows SSO's http/api-errors.ts; the code names follow the book's registry.
 */

import type { ErrorRequestHandler, Response } from 'express';

/** The registry (API-CONTRACT v1). A system may add codes of its own that start with `ERR-` and are documented in its API.md. */
export const ERROR_CODES = {
  'ERR-VALIDATION-FAILED': 400,
  'ERR-UNAUTHENTICATED': 401,
  'ERR-FORBIDDEN': 403,
  'ERR-NOT-FOUND': 404,
  'ERR-CONFLICT': 409,
  'ERR-PRECONDITION-FAILED': 412,
  'ERR-IDEMPOTENCY-MISMATCH': 422,
  'ERR-RATE-LIMITED': 429,
  'ERR-INTERNAL': 500,
  'ERR-UNAVAILABLE': 503,
} as const;

export type RegistryCode = keyof typeof ERROR_CODES;

export interface ErrorDetail {
  field: string;
  message: string;
}

export interface ErrorBody {
  success: false;
  error: { code: string; message: string; details?: ErrorDetail[] };
}

/** An answer the route chose on purpose. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: ErrorDetail[] | undefined;
  readonly headers: Record<string, string> | undefined;

  constructor(
    code: string,
    message: string,
    opts: { status?: number; details?: ErrorDetail[]; headers?: Record<string, string> } = {},
  ) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    const registered = (ERROR_CODES as Record<string, number>)[code];
    this.status = opts.status ?? registered ?? 400;
    this.details = opts.details;
    this.headers = opts.headers;
  }
}

export interface Logger {
  error(obj: Record<string, unknown>, msg?: string): void;
  warn?(obj: Record<string, unknown>, msg?: string): void;
}

const consoleLogger: Logger = {
  error: (obj, msg) => console.error(msg ?? 'error', obj),
};

export function errorBody(code: string, message: string, details?: ErrorDetail[]): ErrorBody {
  return { success: false, error: { code, message, ...(details && details.length ? { details } : {}) } };
}

export function sendError(
  res: Response,
  status: number,
  code: string,
  message: string,
  details?: ErrorDetail[],
  headers?: Record<string, string>,
): void {
  if (res.headersSent) return;
  if (headers) for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.status(status).json(errorBody(code, message, details));
}

export interface DescribedError {
  status: number;
  code: string;
  message: string;
  /** Set when the answer came from a database constraint: the validator should have caught it, so the log records it. */
  constraint?: string;
}

interface PgFields {
  code?: string;
  table?: string;
  column?: string;
  constraint?: string;
}

function pgFields(err: unknown): PgFields {
  if (!err || typeof err !== 'object') return {};
  const e = err as Record<string, unknown>;
  const str = (key: string): string | undefined => (typeof e[key] === 'string' ? (e[key] as string) : undefined);
  return { code: str('code'), table: str('table'), column: str('column'), constraint: str('constraint') };
}

function words(name: string | undefined, fallback: string): string {
  if (!name) return fallback;
  return name.replace(/_/g, ' ');
}

function capitalise(text: string): string {
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

/** A Postgres error as a typed answer, or null when it is not one of the constraint families. Never 500. */
export function describeDatabaseError(err: unknown): DescribedError | null {
  const f = pgFields(err);
  if (!f.code) return null;
  const entity = words(f.table, 'record');
  const field = words(f.column, 'a required field');
  switch (f.code) {
    case '23505':
      return { status: 409, code: 'ERR-CONFLICT', message: `A ${entity} with these details already exists.`, constraint: f.constraint };
    case '23502':
      return { status: 400, code: 'ERR-VALIDATION-FAILED', message: `${capitalise(field)} is required.`, constraint: f.column };
    case '23503':
      return {
        status: 409,
        code: 'ERR-CONFLICT',
        message: 'This change refers to, or is still used by, another record. Refresh and try again.',
        constraint: f.constraint,
      };
    case '23514':
      return { status: 422, code: 'ERR-VALIDATION-FAILED', message: `That value is not allowed for a ${entity}.`, constraint: f.constraint };
    case '22001':
      return { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'One of the values provided is longer than allowed.' };
    case '22003':
      return { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'One of the numbers provided is out of the allowed range.' };
    case '22021':
    case '22P02':
      return { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'One of the values provided is not in a valid format.' };
    default:
      return null;
  }
}

const REQUEST_ERRORS: Record<string, { status: number; code: string; message: string }> = {
  'entity.parse.failed': { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'The request body is not valid JSON.' },
  'request.aborted': { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'The request was interrupted before it finished.' },
  'request.size.invalid': { status: 400, code: 'ERR-VALIDATION-FAILED', message: 'The request size did not match what was sent.' },
  'entity.too.large': { status: 413, code: 'ERR-VALIDATION-FAILED', message: 'The request is larger than the server accepts.' },
  'encoding.unsupported': { status: 415, code: 'ERR-VALIDATION-FAILED', message: 'The content encoding of the request is not supported.' },
  'charset.unsupported': { status: 415, code: 'ERR-VALIDATION-FAILED', message: 'The character set of the request is not supported.' },
};

const STATUS_ANSWERS: Record<number, { code: string; message: string }> = {
  400: { code: 'ERR-VALIDATION-FAILED', message: 'The request could not be understood.' },
  401: { code: 'ERR-UNAUTHENTICATED', message: 'Sign in to continue.' },
  403: { code: 'ERR-FORBIDDEN', message: 'You do not have permission to do that.' },
  404: { code: 'ERR-NOT-FOUND', message: 'That does not exist.' },
  405: { code: 'ERR-VALIDATION-FAILED', message: 'That method is not allowed here.' },
  409: { code: 'ERR-CONFLICT', message: 'That conflicts with the current state. Refresh and try again.' },
  412: { code: 'ERR-PRECONDITION-FAILED', message: 'The record changed since you read it. Refresh and try again.' },
  413: { code: 'ERR-VALIDATION-FAILED', message: 'The request is larger than the server accepts.' },
  415: { code: 'ERR-VALIDATION-FAILED', message: 'That content type is not supported.' },
  422: { code: 'ERR-VALIDATION-FAILED', message: 'The request was understood but cannot be applied.' },
  429: { code: 'ERR-RATE-LIMITED', message: 'Too many requests. Wait a moment and try again.' },
  503: { code: 'ERR-UNAVAILABLE', message: 'The service is not available right now. Try again shortly.' },
};

/** A malformed or oversized request, or an error that declared its own 4xx (or 503) status; null for anything else. */
export function describeRequestError(err: unknown): DescribedError | null {
  if (!err || typeof err !== 'object') return null;
  const e = err as { type?: unknown; status?: unknown; statusCode?: unknown };
  if (typeof e.type === 'string' && REQUEST_ERRORS[e.type]) return { ...REQUEST_ERRORS[e.type]! };
  const status = typeof e.status === 'number' ? e.status : typeof e.statusCode === 'number' ? e.statusCode : undefined;
  if (status && ((status >= 400 && status < 500) || status === 503)) {
    const known = STATUS_ANSWERS[status];
    return { status, code: known?.code ?? 'ERR-VALIDATION-FAILED', message: known?.message ?? 'The request could not be processed.' };
  }
  return null;
}

/** Whether an error is the kind a person can cause and fix (anything the handler would answer below 500). */
export function isClientFault(err: unknown): boolean {
  if (err instanceof ApiError) return err.status < 500;
  const described = describeDatabaseError(err) ?? describeRequestError(err);
  return described !== null && described.status < 500;
}

/**
 * The last-stop Express error handler. Mount it after every router:
 *   app.use(errorHandler({ logger }));
 */
export function errorHandler(opts: { logger?: Logger } = {}): ErrorRequestHandler {
  const log = opts.logger ?? consoleLogger;
  return (err, req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    if (err instanceof ApiError) {
      if (err.status >= 500) log.error({ err: summarise(err), path: req.path, code: err.code }, 'api error');
      sendError(res, err.status, err.code, err.message, err.details, err.headers);
      return;
    }
    const db = describeDatabaseError(err);
    if (db) {
      // A constraint reached means a validator and the schema disagree: record it so the parity gap is fixed.
      (log.warn ?? log.error)({ constraint: db.constraint, path: req.path }, 'database constraint reached');
      sendError(res, db.status, db.code, db.message);
      return;
    }
    const request = describeRequestError(err);
    if (request) {
      sendError(res, request.status, request.code, request.message);
      return;
    }
    log.error({ err: summarise(err), path: req.path }, 'unhandled error');
    sendError(res, 500, 'ERR-INTERNAL', 'Something went wrong on our side. The problem has been recorded.');
  };
}

function summarise(err: unknown): Record<string, unknown> {
  if (err instanceof Error) return { name: err.name, message: err.message, stack: err.stack };
  return { value: String(err) };
}
