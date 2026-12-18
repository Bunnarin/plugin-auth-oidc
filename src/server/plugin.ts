import { Plugin, Gateway } from '@nocobase/server';
import { getAuthUrl, redirect } from './actions';
import { authType } from '../constants';
import { OIDCAuth } from './oidc-auth';
import { resolve, join } from 'path';

export class PluginOIDCServer extends Plugin {
  async afterEnable() {
    const { execSync } = require('child_process');
    execSync('yarn install', {
      cwd: join(process.cwd(), 'storage', 'plugins', '@bunnarin', 'plugin-auth-oidc'),
      stdio: 'pipe',
      encoding: 'utf8'
    });
  }

  async load() {
    this.db.addMigrations({
      namespace: 'auth',
      directory: resolve(__dirname, 'migrations'),
      context: { plugin: this },
    });

    this.app.authManager.registerTypes(authType, {
      auth: OIDCAuth,
    });

    this.app.resourceManager.define({
      name: 'oidc',
      actions: {
        getAuthUrl,
        redirect,
      },
    });

    this.app.acl.allow('oidc', '*', 'public');

    Gateway.getInstance().addAppSelectorMiddleware(async (ctx: any, next: any) => {
      const { req } = ctx;
      const url = new URL(req.url, `http://${req.headers.host}`);
      const params = url.searchParams;
      const state = params.get('state');

      if (!state) {
        return next();
      }

      const search = new URLSearchParams(state);
      const appName = search.get('app');

      if (appName) {
        ctx.resolvedAppName = appName;
      }

      await next();
    });
  }
}

export default PluginOIDCServer;
