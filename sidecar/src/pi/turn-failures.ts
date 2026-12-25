import { publicIsContextOverflow, type PublicAssistantMessage } from './ai-public-sdk.js';

const NO_KEY = /\bno api key\b|\bno model selected\b/iu;
const NO_CREDIT =
  /insufficient_quota|credit balance|billing|exceeded your current quota|quota exceeded|usage.?limit|out of budget|payment required/iu;
const KEY_REFUSED = /authentication_error|invalid.?api.?key|incorrect api key|unauthori[sz]ed/iu;
const RATE_LIMITED = /rate.?limit|too many requests|throttling/iu;
const UNAVAILABLE = /overloaded|at capacity|server.?error|service.?unavailable/iu;
const UNREACHABLE =
  /connection.?(?:error|refused|lost|closed)|network.?error|fetch failed|socket hang up|other side closed|terminated|timed? ?out|ECONN|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|EPIPE/iu;

/**
 * Pi does not throw when a provider refuses a request. It ends the reply with
 * `stopReason: 'error'` and keeps the provider's words in `errorMessage`. Those
 * words can quote a key, a prompt or an account, so only a fixed code leaves here.
 */
export function turnFailureCode(message: string | undefined): string {
  if (!message) return 'provider-turn-failed';
  const status = Number(/^(?:[\w -]+ API error \()?([45]\d\d)(?!\d)/iu.exec(message)?.[1]);
  if (NO_KEY.test(message)) return 'provider-key-missing';
  if (status === 402 || NO_CREDIT.test(message)) return 'provider-credit-exhausted';
  if (isTooLong(message)) return 'conversation-too-long';
  if (status === 401 || status === 403 || KEY_REFUSED.test(message)) return 'provider-key-refused';
  if (status === 429 || RATE_LIMITED.test(message)) return 'provider-rate-limited';
  if (status === 404) return 'provider-model-unavailable';
  if (status >= 500 || UNAVAILABLE.test(message)) return 'provider-unavailable';
  if (Number.isNaN(status) && UNREACHABLE.test(message)) return 'provider-unreachable';
  return 'provider-turn-failed';
}

function isTooLong(errorMessage: string): boolean {
  return publicIsContextOverflow({ stopReason: 'error', errorMessage } as PublicAssistantMessage);
}
