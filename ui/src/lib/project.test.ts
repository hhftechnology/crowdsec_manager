import { expect, test } from 'vitest'
import { project } from './project'

test('the project links are the ones of the menu, all on https', () => {
  expect(project.docs).toBe('https://forum.hhf.technology/c/docs/crowdsec-manager-docs/110')
  expect(project.source).toBe('https://github.com/hhftechnology/crowdsec_manager')
  expect(project.forum).toBe('https://forum.hhf.technology')
})
