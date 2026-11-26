export type TokenAuthMethod =
  | 'client_secret_basic'
  | 'client_secret_post'
  | 'private_key_jwt'
  | 'none';

export type CryptoLikeKey = CryptoKey | Uint8Array;

export interface NidConfig {
  clientId: string;
  clientSecret?: string;
  redirectUri?: string;
  idpUrl?: string;
  tenantId?: string;
  tokenAuthMethod?: TokenAuthMethod;
  privateKey?: CryptoLikeKey;
  keyId?: string;
  clientAssertionAlg?: 'RS256' | 'ES256';
  clockToleranceSeconds?: number;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface AuthUrlOptions {
  state: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  scopes?: string[];
  extraParams?: Record<string, string>;
}

export interface LogoutOptions {
  idTokenHint?: string;
  postLogoutRedirectUri?: string;
  state?: string;
}

export interface TokenSet {
  access_token: string;
  id_token?: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
  scope?: string;
}

export interface UserInfo {
  sub: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  picture?: string;
  email?: string;
  email_verified?: boolean;
  tid?: string;
}

export interface OIDCMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  revocation_endpoint?: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  response_types_supported?: string[];
  subject_types_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  scopes_supported?: string[];
  code_challenge_methods_supported?: string[];
  backchannel_logout_supported?: boolean;
  backchannel_logout_session_supported?: boolean;
}

export interface NidClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  token_use?: 'access' | 'id' | string;
  reg?: string;
  tid?: string;
  amr?: string[];
  scp?: string[];
  scope?: string;
  nonce?: string;
  at_hash?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  [key: string]: unknown;
}

export interface NidSession {
  sub: string;
  tid?: string;
  reg?: string;
  amr: string[];
  scp: string[];
  jti?: string;
  tokenUse?: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  claims: NidClaims;
}

export interface LogoutClaims {
  iss: string;
  sub?: string;
  aud: string | string[];
  sid?: string;
  jti: string;
  iat?: number;
  events: Record<string, unknown>;
  claims: NidClaims;
}

export interface PKCEPair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface VerifyIDTokenOptions {
  nonce?: string;
  accessToken?: string;
}
