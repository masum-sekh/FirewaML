
export interface AppConfig {
  readonly appName: string;
  readonly appVersion: string;
  readonly apiBaseUrl: string;
  readonly gatewayTimeoutMs: number;
  readonly environment: string;
}

const env = import.meta.env;

export const appConfig: AppConfig = {
  appName: 'FirewaML',
  appVersion: '1.5.0-neumorphic',

  // Requests go through the local Vite proxy.
  apiBaseUrl: '/api/firewaml',

  gatewayTimeoutMs:
    Number(env.VITE_GATEWAY_TIMEOUT_MS) > 0
      ? Number(env.VITE_GATEWAY_TIMEOUT_MS)
      : 30000,

  environment:
    typeof env.VITE_APP_ENV === 'string' &&
    env.VITE_APP_ENV.trim().length > 0
      ? env.VITE_APP_ENV.trim()
      : 'development',
};
