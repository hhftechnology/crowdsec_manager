// Light or dark. Without a choice the page follows the device. YADS switches its tokens on the class
// "dark" of <html>, so this is all there is to it. The full choice (device, light, dark) comes with
// Preferences; the button in the menu switches between light and dark and remembers it.
const key = 'csm-theme'

const dark = () => {
  const chosen = localStorage.getItem(key)
  return chosen ? chosen === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches
}

export const applyTheme = () => {
  document.documentElement.classList.toggle('dark', dark())
}

export const toggleTheme = () => {
  localStorage.setItem(key, dark() ? 'light' : 'dark')
  applyTheme()
}
