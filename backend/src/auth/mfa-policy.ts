/**
 * Per-application two-factor sign-in and the `amr` claim (KUP book P5A-09, decision B17).
 *
 * `mfa.requiredApps` (platform setting, platform administrator only) lists the applications whose sign-in needs a second factor. For such an
 * application:
 *   - a person with an authenticator enrolled signs in as usual and the id_token carries `amr: ['pwd','otp','mfa']`;
 *   - a person WITHOUT one is refused with a plain message (v1 does not enrol inside the sign-in);
 *   - a person who already has an SSO session made without the second factor is sent back through sign-in (the interaction policy check
 *     in oidc/provider.ts), so an old password-only session cannot walk into the application.
 * Applications not in the list are unchanged except that their id_token now also carries `amr` (additive; RFC 8176 values).
 */
import { getList } from '../settings/store.js';

/** Authentication methods, RFC 8176: `pwd` password, `otp` one-time password, `mfa` more than one factor was used. */
export const AMR_PASSWORD: string[] = ['pwd'];
export const AMR_MFA: string[] = ['pwd', 'otp', 'mfa'];

export const MFA_REQUIRED_MESSAGE = 'Two-factor sign-in is required for this application. Turn it on under Portal > Security, then come back.';

/** Whether this client is in `mfa.requiredApps`. Read at each sign-in, so a console change applies to the very next one. */
export function mfaRequiredForClient(clientId: string | undefined): boolean {
  if (!clientId) return false;
  try {
    return getList('mfa.requiredApps').includes(clientId);
  } catch {
    // The setting cannot be read (store not loaded). An unreadable requirement must not silently become "not required":
    // fail closed for the sign-in decision, which is the safe direction for a control that exists to add a factor.
    return true;
  }
}

/** True when a session's recorded methods include a second factor. */
export function sessionHasMfa(amr: unknown): boolean {
  return Array.isArray(amr) && amr.includes('mfa');
}
