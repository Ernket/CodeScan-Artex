// ApiError is thrown by http() for non-2xx responses. Keeping the HTTP status
// lets callers such as Dreamer settings distinguish a 409 revision conflict
// from a transient failure without parsing the error message.
export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}
