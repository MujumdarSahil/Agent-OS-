import { expect, test } from '@playwright/test'
import { isRemoteImageSrc } from '../src/components/SafeMarkdown'

const remote = [
  'http://host/x.png',
  'https://host/x.png',
  'HTTPS://host/x.png',
  'HtTp://host/x.png',
  '//host/x.png',
  '/\\host/x.png',
  '/%5Chost/x.png',
  '\\\\host/x.png',
  '  https://host/x.png',
  '/\t/host/x.png',
  'ftp://host/x.png',
]

const local = ['x.png', './a/x.png', '../x.png', '/static/x.png', 'data:image/png;base64,iVBORw0KGgo=', 'DATA:image/gif;base64,R0lGOD']

test('remote image sources are recognised', () => {
  for (const src of remote) expect(isRemoteImageSrc(src), JSON.stringify(src)).toBe(true)
})

test('relative and data: sources are allowed', () => {
  for (const src of local) expect(isRemoteImageSrc(src), src).toBe(false)
})
