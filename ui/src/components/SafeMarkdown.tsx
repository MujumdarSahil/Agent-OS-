import ReactMarkdown from 'react-markdown'

interface SafeMarkdownProps {
  content: string
  className?: string
}

const LOCAL_BASE = 'https://local.invalid'

/**
 * True unless `src` is a relative path or a data:/blob: URL. The URL is parsed the way a browser
 * parses it, so upper-case schemes, backslashes and stray whitespace do not get through.
 */
export function isRemoteImageSrc(src: string): boolean {
  try {
    // react-markdown percent-encodes backslashes before the image component sees them
    const url = new URL(src.replace(/%5c/gi, '\\'), LOCAL_BASE)
    if (url.protocol === 'data:' || url.protocol === 'blob:') return false
    return url.origin !== LOCAL_BASE
  } catch {
    return true
  }
}

export default function SafeMarkdown({ content, className = '' }: SafeMarkdownProps) {
  return (
    <div className={`safe-markdown ${className}`}>
      <ReactMarkdown
        components={{
          // Remote images are strictly blocked to prevent tracking / exfiltration
          img: ({ src, alt, ...props }) => {
            if (!src || isRemoteImageSrc(src)) {
              return (
                <span
                  style={{
                    display: 'inline-block',
                    padding: '2px 8px',
                    margin: '2px 0',
                    fontSize: '12px',
                    color: 'var(--accent-red)',
                    background: 'rgb(var(--rgb-red) / 0.1)',
                    border: '1px dashed var(--accent-red)',
                    borderRadius: '4px',
                  }}
                >
                  [Remote image blocked: {alt || 'image'}]
                </span>
              )
            }
            return <img src={src} alt={alt} {...props} />
          },
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  )
}
