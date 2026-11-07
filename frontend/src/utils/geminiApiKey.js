/** Mirrors the backend rule: visible ASCII without spaces, at least 16 characters. Blank means "no change". */
const GEMINI_API_KEY_PATTERN = /^[\x21-\x7E]{16,512}$/

export const GEMINI_API_KEY_MAX_LENGTH = 512
export const GEMINI_AI_STUDIO_URL = 'https://aistudio.google.com/apikey'

export function isValidGeminiApiKey(value) {
  const trimmed = (value ?? '').trim()
  return trimmed === '' || GEMINI_API_KEY_PATTERN.test(trimmed)
}
