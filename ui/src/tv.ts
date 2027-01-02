// YADS is written for tailwind-variants 3. Version 4 moved what it uses, and its full build carries a second copy of
// tailwind-merge. This file gives YADS the small build and the merger it already has: 21 KB less to download.
// vite.config.ts and tsconfig.json send every `tailwind-variants` import here. Remove it when YADS moves to 4.
import { extendTailwindMerge } from 'tailwind-merge'
import { createTV } from 'tailwind-variants/lite'

export type { VariantProps } from 'tailwind-variants/lite'

/** YADS fills this in `lib/cn.ts` with its own names. */
export const defaultConfig: { twMergeConfig?: Parameters<typeof extendTailwindMerge>[0] } = {}

let merge: ((classes: string) => string) | undefined
export const tv = createTV({ twMerge: (classes: string) => (merge ??= extendTailwindMerge(defaultConfig.twMergeConfig ?? {}))(classes) })
