import type { CSSProperties } from 'react'

/** An `.onb-rise` element's place in its step's entrance: each rises 40ms after the one before it (onboarding.css). */
export const rise = (index: number) => ({ '--i': index }) as CSSProperties
