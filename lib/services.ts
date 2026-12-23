import { identity } from './identity';

// Shared online services. Their records name no computer, so the service stands in the computer field and lets the
// sign-in checks compare accounts. Everyone uses the same service, so it never links two people's activity.
export const M365 = 'Microsoft 365';
export const MAIL = 'Email gateway';
const SERVICES = new Set([M365.toLowerCase(), MAIL.toLowerCase()]);
export const isService = (host: string) => SERVICES.has(host.trim().toLowerCase());
/** The computer in a record, or nothing when it is missing or names a shared service. */
export const computer = (host: string) => isService(host) ? '' : identity(host);
