import { AuthConfig, BaseAuth } from '@nocobase/auth';
import { Issuer, BaseClient } from 'openid-client';
import { cookieName } from '../constants';
import * as zlib from 'zlib';
import * as crypto from 'crypto';

// JWS alg -> node:crypto verify parameters. ES* signatures are raw r||s (ieee-p1363), not DER.
const JWS_ALGORITHMS: Record<string, { digest: string | null; keyOptions?: Partial<crypto.VerifyKeyObjectInput> }> = {
  RS256: { digest: 'sha256' },
  RS384: { digest: 'sha384' },
  RS512: { digest: 'sha512' },
  PS256: { digest: 'sha256', keyOptions: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } },
  PS384: { digest: 'sha384', keyOptions: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 } },
  PS512: { digest: 'sha512', keyOptions: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 } },
  ES256: { digest: 'sha256', keyOptions: { dsaEncoding: 'ieee-p1363' } },
  ES256K: { digest: 'sha256', keyOptions: { dsaEncoding: 'ieee-p1363' } },
  ES384: { digest: 'sha384', keyOptions: { dsaEncoding: 'ieee-p1363' } },
  ES512: { digest: 'sha512', keyOptions: { dsaEncoding: 'ieee-p1363' } },
  EdDSA: { digest: null },
};

export class OIDCAuth extends BaseAuth {
  constructor(config: AuthConfig) {
    const { ctx } = config;
    super({
      ...config,
      userCollection: ctx.db.getCollection('users'),
    });
  }

  getRedirectUri() {
    const ctx = this.ctx;

    if (process.env.OIDC_REDIRECT_BASE_URL) {
      return `${process.env.OIDC_REDIRECT_BASE_URL}${process.env.API_BASE_PATH}oidc:redirect`;
    }

    const { http, port } = this.getOptions();
    const protocol = http ? 'http' : 'https';
    const host = port ? `${ctx.hostname}${port ? `:${port}` : ''}` : ctx.host;
    return `${protocol}://${host}${process.env.API_BASE_PATH}oidc:redirect`;
  }

  getOptions() {
    return this.options?.oidc || {};
  }

  getExchangeBody() {
    const options = this.getOptions();
    const { exchangeBodyKeys } = options;
    if (!exchangeBodyKeys) {
      return {};
    }
    const body: any = {};
    exchangeBodyKeys
      .filter((item: any) => item.enabled)
      .forEach((item: any) => {
        const name = item.paramName || item.optionsKey;
        body[name] = options[item.optionsKey];
      });
    return body;
  }

  mapField(userInfo: any) {
    const { fieldMap } = this.getOptions();
    if (!fieldMap) {
      return userInfo;
    }
    fieldMap.forEach((item: any) => {
      const { source, target } = item;
      if (userInfo[source]) {
        userInfo[target] = userInfo[source];
      }
    });
    return userInfo;
  }

  /**
   * Telegram's edge serves some responses gzip-encoded even when the client doesn't ask for it, and openid-client 5 never
   * decompresses, so its JSON.parse fails with `Unexpected token '\x1f', "\x1f�..." is not valid JSON`. fetch() decodes
   * Content-Encoding itself; the magic-byte check covers gzip sent without that header.
   */
  async fetchJson(url: string) {
    const res = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!res.ok) {
      throw new Error(`GET ${url} failed with HTTP ${res.status}`);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    const isGzip = bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
    return JSON.parse(new TextDecoder().decode(isGzip ? new Uint8Array(zlib.gunzipSync(bytes)) : bytes));
  }

  /**
   * Verifies the id_token's signature, iss, aud and exp: what client.callback() checked before. We don't let
   * openid-client do it because its JWKS fetch breaks on Telegram's gzip responses (see fetchJson).
   */
  async verifyIdToken(client: BaseClient, idToken: string) {
    const { clientId, idTokenSignedResponseAlg } = this.getOptions();
    const expectedAlg = idTokenSignedResponseAlg || 'RS256';
    const [headerB64, payloadB64, signatureB64] = idToken.split('.');
    if (!signatureB64) {
      throw new Error('id_token is not a signed JWT');
    }
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8'));
    const claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));

    if (header.alg !== expectedAlg) {
      throw new Error(`unexpected id_token alg: expected ${expectedAlg}, got ${header.alg}`);
    }
    const verifyOptions = JWS_ALGORITHMS[header.alg];
    if (!verifyOptions) {
      throw new Error(`unsupported id_token alg: ${header.alg}`);
    }

    const { jwks_uri } = client.issuer.metadata;
    if (!jwks_uri) {
      throw new Error('issuer has no jwks_uri to verify the id_token with');
    }
    const { keys = [] } = await this.fetchJson(jwks_uri);
    const jwk = keys.find(
      (k: any) =>
        (header.kid ? k.kid === header.kid : true) && (!k.use || k.use === 'sig') && (!k.alg || k.alg === header.alg),
    );
    if (!jwk) {
      throw new Error(`no key in jwks_uri matches id_token kid ${header.kid}`);
    }

    const valid = crypto.verify(
      verifyOptions.digest,
      // Uint8Array copies: newer @types/node no longer accepts Buffer where Uint8Array<ArrayBuffer> is expected
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
      { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), ...verifyOptions.keyOptions },
      new Uint8Array(Buffer.from(signatureB64, 'base64url')),
    );
    if (!valid) {
      throw new Error('id_token signature is invalid');
    }

    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const now = Math.floor(Date.now() / 1000);
    const clockTolerance = 60;
    if (claims.iss !== client.issuer.metadata.issuer) {
      throw new Error(`id_token iss mismatch: expected ${client.issuer.metadata.issuer}, got ${claims.iss}`);
    }
    if (!audiences.includes(clientId)) {
      throw new Error(`id_token aud does not include client_id ${clientId}`);
    }
    if (typeof claims.exp !== 'number' || claims.exp + clockTolerance < now) {
      throw new Error('id_token has expired');
    }
  }

  async createOIDCClient(): Promise<BaseClient> {
    const { issuer, clientId, clientSecret, idTokenSignedResponseAlg } = this.getOptions();

    let oidc;
    try {
      oidc = await Issuer.discover(issuer);
    } catch (err: any) {
      this.ctx.logger.info('OIDC Issuer.discover failed. Attempting manual fetch and gzip decompression...', {
        issuer,
        error: err.message,
      });
      try {
        const metadata = await this.fetchJson(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
        oidc = new Issuer(metadata);
      } catch (fallbackErr: any) {
        this.ctx.logger.error('OIDC manual fetch fallback also failed', { error: fallbackErr.message });
        throw err; // throw original error
      }
    }

    return new oidc.Client({
      client_id: clientId,
      client_secret: clientSecret,
      id_token_signed_response_alg: idTokenSignedResponseAlg || 'RS256',
    });
  }

  async validate() {
    const ctx = this.ctx;
    const { params: values } = ctx.action;
    const { userInfoMethod = 'GET', accessTokenVia = 'header', stateToken } = this.getOptions();

    const token = stateToken || ctx.cookies.get(cookieName);
    const search = new URLSearchParams(decodeURIComponent(values.state));

    if (search.get('token') !== token) {
      ctx.logger.error('nocobase_oidc state mismatch', { method: 'validate' });
      return null;
    }

    const client = await this.createOIDCClient();

    if (values.iss && values.iss !== client.issuer.metadata.issuer) {
      throw new Error(`iss mismatch, expected ${client.issuer.metadata.issuer}, got: ${values.iss}`);
    }

    // grant() is the plain token exchange; client.callback() would also fetch the JWKS through openid-client, which breaks
    // on Telegram's gzip responses, so the id_token is verified by verifyIdToken() instead.
    const tokens = await client.grant({
      ...this.getExchangeBody(),
      grant_type: 'authorization_code',
      code: values.code,
      redirect_uri: this.getRedirectUri(),
    });
    if (tokens.id_token) {
      await this.verifyIdToken(client, tokens.id_token);
    }

    // Check if the token response itself contains an error (e.g. invalid_grant)
    if ((tokens as any).error) {
      throw new Error(
        `Token exchange failed: ${(tokens as any).error}${
          (tokens as any).error_description ? ' - ' + (tokens as any).error_description : ''
        }`,
      );
    }

    let userInfo;
    if (client.issuer.metadata.issuer.includes('telegram')) {
      if (tokens.id_token) {
        userInfo = tokens.claims();
      } else {
        try {
          if (tokens.access_token && tokens.access_token.split('.').length === 3) {
            const payload = Buffer.from(tokens.access_token.split('.')[1], 'base64').toString('utf-8');
            userInfo = JSON.parse(payload);
          } else if (tokens.sub || tokens.id || tokens.email || tokens.username) {
            // Claims might be returned directly in the token response root!
            userInfo = { ...tokens };
          } else {
            this.ctx.logger.error('No claims found in Telegram token response', { tokens });
            // Fallback to userinfo even though it might throw, just in case
            userInfo = await client.userinfo(tokens, {
              method: userInfoMethod,
              via: accessTokenVia !== 'query' ? accessTokenVia : 'header',
              params: accessTokenVia === 'query' ? { access_token: tokens.access_token } : {},
            });
          }
        } catch (e: any) {
          this.ctx.logger.error('Failed to get userinfo for telegram fallback', { error: e.message, tokens });
          // If we still have some identifying info in tokens, use it
          if (tokens.sub || tokens.email) {
            userInfo = { ...tokens };
          } else {
            throw new Error('Telegram provider did not return an id_token and userinfo failed: ' + e.message);
          }
        }
      }
    } else {
      userInfo = await client.userinfo(tokens, {
        method: userInfoMethod,
        via: accessTokenVia !== 'query' ? accessTokenVia : 'header',
        params: accessTokenVia === 'query' ? { access_token: tokens.access_token } : {},
      });
    }

    const mappedUserInfo = this.mapField(userInfo);
    const { username, name, sub, email, phone } = mappedUserInfo;
    const authenticator = this.authenticator as any;

    this.ctx.logger.info('OIDC Validation: ', { mappedUserInfo, userBindField: this.getOptions().userBindField });

    let user = await authenticator.findUser(sub);

    const updateOverwrittenFields = async (foundUser: any) => {
      const { fieldMap = [] } = this.getOptions();
      const updates: any = {};
      let hasUpdates = false;

      for (const item of fieldMap) {
        if (mappedUserInfo[item.target] === undefined) continue;

        const needsUpdate =
          (!item.overwrite && !foundUser.get(item.target)) ||
          (item.overwrite && foundUser.get(item.target) !== mappedUserInfo[item.target]);

        if (!needsUpdate) continue;

        const newValue = mappedUserInfo[item.target];

        // Before updating a unique field, check no other user already owns this value.
        // This prevents SequelizeUniqueConstraintError when a value was reassigned
        // from one person to another but the DB constraint fires during the UPDATE.
        try {
          const conflict = await this.userRepository.findOne({
            filter: { [item.target]: newValue },
          });
          if (conflict && conflict.id !== foundUser.id) {
            this.ctx.logger.warn(
              `OIDC updateOverwrittenFields: skipping field "${item.target}" because value is already owned by user ${conflict.id}`,
              { field: item.target, value: newValue, foundUserId: foundUser.id, conflictUserId: conflict.id },
            );
            continue;
          }
        } catch (checkErr: any) {
          this.ctx.logger.warn(
            `OIDC updateOverwrittenFields: conflict check failed for field "${item.target}", skipping`,
            { error: checkErr.message },
          );
          continue;
        }

        updates[item.target] = newValue;
        hasUpdates = true;
      }

      if (hasUpdates) await foundUser.update(updates);
    };

    const { userBindField = ['email'] } = this.getOptions();
    const bindFields = Array.isArray(userBindField) ? userBindField : [userBindField];
    const orConditions: any[] = [];

    bindFields.forEach((field) => {
      const bindValue = mappedUserInfo[field];
      if (bindValue) {
        orConditions.push({ [field]: bindValue });
      }
    });

    if (user) {
      // Verify the sub-linked user still owns the incoming bind-field values.
      // If another user now owns them (e.g. phone was transferred), the stale
      // sub link must be re-pointed to the correct user.
      if (orConditions.length > 0) {
        const bindFieldUser = await this.userRepository.findOne({ filter: { $or: orConditions } });

        if (bindFieldUser && bindFieldUser.id !== user.id) {
          this.ctx.logger.warn(
            'OIDC: sub is linked to a different user than what bind fields resolve to. Re-linking sub to correct user.',
            { subUserId: user.id, bindFieldUserId: bindFieldUser.id, bindFields, orConditions },
          );

          // Detach the sub from the old (stale) user and re-attach to the correct user.
          try {
            await this.ctx.db.getRepository('usersAuthenticators').destroy({
              filter: { authenticator: authenticator.name, userId: user.id, uuid: sub },
            });
          } catch (removeErr: any) {
            this.ctx.logger.warn('OIDC: failed to remove stale sub link', { error: removeErr.message });
          }

          await authenticator.addUser(bindFieldUser.id, { through: { uuid: sub } });
          await updateOverwrittenFields(bindFieldUser);
          return bindFieldUser;
        }
      }

      await updateOverwrittenFields(user);
      return user;
    }

    if (orConditions.length > 0) user = await this.userRepository.findOne({ filter: { $or: orConditions } });

    this.ctx.logger.info('OIDC Found User: ', { user: user ? user.id : null, bindFields, orConditions });

    if (user) {
      await authenticator.addUser(user.id, {
        through: { uuid: sub },
      });
      await updateOverwrittenFields(user);
      return user;
    }

    const publicOpts = this.options?.public || {};
    this.ctx.logger.info('OIDC autoSignup check: ', { publicOpts, options: this.options });

    if (!publicOpts.autoSignup) {
      throw new Error(`User not found (autoSignup is ${publicOpts.autoSignup})`);
    }

    // @ts-ignore
    if (username && !this.validateUsername(username)) {
      throw new Error(`Username must be 2-16 characters in length (excluding @.<>"'/)`);
    }

    const newUserData: any = { username, email };

    const { fieldMap = [] } = this.getOptions();
    fieldMap.forEach((item: any) => {
      if (item.target && mappedUserInfo[item.target] !== undefined) {
        newUserData[item.target] = mappedUserInfo[item.target];
      }
    });

    return await authenticator.newUser(sub, newUserData);
  }
}
