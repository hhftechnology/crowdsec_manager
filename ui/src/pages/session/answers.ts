// What a person reads when signing in or setting up went wrong. Never which of name and password was wrong.

/** 90 seconds is "2 minutes": a person can wait that long, and may try a little later than asked. */
export const waitFor = (seconds: number) => {
  if (!Number.isFinite(seconds) || seconds <= 60) return 'Try again in 1 minute.'
  const minutes = Math.ceil(seconds / 60)
  return minutes < 90 ? `Try again in ${minutes} minutes.` : `Try again in ${Math.ceil(minutes / 60)} hours.`
}

export const noAnswer = 'The manager did not answer. Check that it is running, then try again.'
