export class NidError extends Error {
  public readonly code: string;
  public readonly statusCode?: number;

  constructor(message: string, code = 'nid_error', statusCode?: number) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class NidConfigError extends NidError {
  constructor(message: string) {
    super(message, 'invalid_config');
  }
}

export class NidAuthError extends NidError {
  constructor(message: string, code = 'unauthorized', statusCode = 401) {
    super(message, code, statusCode);
  }
}

export class NidTokenError extends NidError {
  constructor(message: string, code = 'invalid_token', statusCode = 401) {
    super(message, code, statusCode);
  }
}

export class NidOAuthError extends NidError {
  public readonly oauthError: string;
  public readonly errorDescription?: string;

  constructor(oauthError: string, errorDescription?: string, statusCode = 400) {
    const suffix = errorDescription ? `: ${errorDescription}` : '';
    super(`nid: oauth error (${statusCode} ${oauthError})${suffix}`, oauthError, statusCode);
    this.oauthError = oauthError;
    this.errorDescription = errorDescription;
  }
}
