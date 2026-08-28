import { useState, useEffect, useCallback } from 'react';

// Character sets
const UPPERCASE_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE_CHARS = 'abcdefghijklmnopqrstuvwxyz';
const NUMBER_CHARS = '0123456789';
const SYMBOL_CHARS = '~!@#$%^&*()_+-=[]{}|;:,./<>?';

/**
 * Returns a uniformly distributed integer in [0, maxExclusive) using the Web
 * Crypto CSPRNG.
 *
 * Math.random must not be used for anything a password depends on: V8
 * implements it as xorshift128+, whose internal state can be recovered from a
 * short run of outputs, which would expose passwords generated before and
 * after any the attacker observed.
 *
 * Rejection sampling discards the tail of the 32-bit range that does not
 * divide evenly by maxExclusive. A plain modulo would bias the result toward
 * lower values -- SYMBOL_CHARS is 28 characters and does not divide 2^32
 * evenly, so the skew would be real rather than theoretical.
 *
 * @param {number} maxExclusive - Exclusive upper bound; must be a positive integer.
 */
function secureRandomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
    throw new RangeError('maxExclusive must be a positive integer');
  }

  const range = 0x100000000; // 2^32, the number of values a Uint32 can hold
  const limit = range - (range % maxExclusive);
  const buffer = new Uint32Array(1);

  let value: number;
  do {
    globalThis.crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);

  return value % maxExclusive;
}

/**
 * Shuffles an array in place using the Fisher-Yates algorithm.
 * @param {Array<any>} array - The array to shuffle.
 */
function shuffleArray<T>(array: T[]): T[] {
  for (let i = array.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
}

/**
 * Main application component for the Password Generator.
 */
function App() {
  // State for the generated password
  const [password, setPassword] = useState('');
  
  // State for password length
  const [length, setLength] = useState(14);
  
  // States for character type options
  const [useUppercase, setUseUppercase] = useState(true);
  const [useLowercase, setUseLowercase] = useState(true);
  const [useNumbers, setUseNumbers] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);
  
  // State to show copy confirmation
  const [copied, setCopied] = useState(false);

  /**
   * Generates a new password based on the current settings.
   * Memoized with useCallback to prevent unnecessary re-renders.
   */
  const generatePassword = useCallback(() => {
    let charPool = '';
    const guaranteedChars: string[] = [];

    // Build the character pool and guaranteed characters list
    if (useUppercase) {
      charPool += UPPERCASE_CHARS;
      guaranteedChars.push(UPPERCASE_CHARS[secureRandomInt(UPPERCASE_CHARS.length)]);
    }
    if (useLowercase) {
      charPool += LOWERCASE_CHARS;
      guaranteedChars.push(LOWERCASE_CHARS[secureRandomInt(LOWERCASE_CHARS.length)]);
    }
    if (useNumbers) {
      charPool += NUMBER_CHARS;
      guaranteedChars.push(NUMBER_CHARS[secureRandomInt(NUMBER_CHARS.length)]);
    }
    if (useSymbols) {
      charPool += SYMBOL_CHARS;
      guaranteedChars.push(SYMBOL_CHARS[secureRandomInt(SYMBOL_CHARS.length)]);
    }

    // Handle case where no options are selected
    if (charPool === '') {
      setPassword('');
      return;
    }

    const passwordChars = [...guaranteedChars];
    const remainingLength = length - guaranteedChars.length;

    // Fill the rest of the password
    for (let i = 0; i < remainingLength; i++) {
      passwordChars.push(charPool[secureRandomInt(charPool.length)]);
    }

    // Shuffle the final password array to mix guaranteed chars
    const finalPassword = shuffleArray(passwordChars).join('');
    
    // Set the password, ensuring it's not longer than the desired length
    // (can happen if length is less than number of guaranteed chars)
    setPassword(finalPassword.slice(0, length));

  }, [length, useUppercase, useLowercase, useNumbers, useSymbols]);

  /**
   * Effect to generate a new password whenever settings change.
   */
  useEffect(() => {
    generatePassword();
  }, [generatePassword]);

  /**
   * Copies the current password to the clipboard.
   * Uses modern Clipboard API with fallback for older browsers.
   */
  const copyToClipboard = async () => {
    if (!password) return;

    try {
      // Try modern Clipboard API first
      if (navigator.clipboard && globalThis.isSecureContext) {
        await navigator.clipboard.writeText(password);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      } else {
        // Fallback for older browsers
        const el = document.createElement('textarea');
        el.value = password;
        el.setAttribute('readonly', '');
        el.style.position = 'absolute';
        el.style.left = '-9999px';
        document.body.appendChild(el);
        el.select();
        document.execCommand('copy');
        document.body.removeChild(el);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }
    } catch (err) {
      console.error('Failed to copy password: ', err);
    }
  };

  /**
   * Handles slider change and updates the length state.
   */
  const handleSliderChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setLength(Number(e.target.value));
  };

  /**
   * Prevents unchecking the last remaining checkbox.
   */
  const handleCheckboxChange = (setter: (value: boolean) => void, currentValue: boolean) => {
    const otherCheckboxes = [useUppercase, useLowercase, useNumbers, useSymbols];
    const checkedCount = otherCheckboxes.filter(Boolean).length;
    
    // Only allow unchecking if it's not the last one
    if (currentValue && checkedCount === 1) {
      return; // Do nothing
    }
    
    setter(!currentValue);
  };

  return (
    <div className="flex items-center justify-center min-h-screen bg-gray-100 font-inter p-4">
      <div className="w-full max-w-lg p-6 sm:p-8 bg-white rounded-lg shadow-xl">
        <h1 className="text-2xl sm:text-3xl font-bold text-center text-gray-800 mb-6">
          Password Generator
        </h1>

        {/* Password Display and Actions */}
        <div className="flex flex-col sm:flex-row space-y-2 sm:space-y-0 sm:space-x-2 mb-6">
          <input
            type="text"
            value={password}
            readOnly
            className="flex-grow p-3 border border-gray-300 rounded-lg text-lg font-mono bg-gray-50 text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
            placeholder="Your password will appear here"
          />
          <div className="flex space-x-2">
            <button
              onClick={copyToClipboard}
              className={`w-1/2 sm:w-auto p-3 rounded-lg text-white font-medium transition-colors duration-200 ${
                copied
                  ? 'bg-green-500 hover:bg-green-600'
                  : 'bg-blue-600 hover:bg-blue-700'
              }`}
            >
              {copied ? 'Copied!' : 'Copy'}
            </button>
            <button
              onClick={generatePassword}
              className="w-1/2 sm:w-auto p-3 bg-gray-600 text-white rounded-lg hover:bg-gray-700 transition-colors duration-200"
              title="Regenerate Password"
            >
              {/* Refresh Icon SVG */}
              <svg
                xmlns="http://www.w3.org/2000/svg"
                className="h-5 w-5"
                fill="none"
                viewBox="0 0 24 24"
                stroke="currentColor"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m-15.357-2a8.001 8.001 0 0015.357 2m0 0H15"
                />
              </svg>
            </button>
          </div>
        </div>

        {/* Password Length Slider */}
        <div className="mb-6">
          <div className="flex justify-between items-center mb-2">
            <label
              htmlFor="length"
              className="text-lg font-medium text-gray-700"
            >
              Password Length
            </label>
            <span className="text-lg font-bold text-blue-600 w-12 text-center p-1 bg-blue-50 rounded-lg">
              {length}
            </span>
          </div>
          <input
            id="length"
            type="range"
            min="4"
            max="128"
            value={length}
            onChange={handleSliderChange}
            className="w-full h-2 bg-gray-200 rounded-lg appearance-none cursor-pointer"
          />
        </div>

        {/* Character Options */}
        <div>
          <h2 className="text-lg font-medium text-gray-700 mb-3">Options</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            
            {/* Checkbox Item */}
            <div className="flex items-center p-3 bg-gray-50 rounded-lg border border-gray-200">
              <input
                id="uppercase"
                type="checkbox"
                checked={useUppercase}
                onChange={() => handleCheckboxChange(setUseUppercase, useUppercase)}
                className="w-5 h-5 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500"
              />
              <label
                htmlFor="uppercase"
                className="ml-2 text-md font-medium text-gray-800 cursor-pointer"
              >
                Uppercase (A-Z)
              </label>
            </div>

            {/* Checkbox Item */}
            <div className="flex items-center p-3 bg-gray-50 rounded-lg border border-gray-200">
              <input
                id="lowercase"
                type="checkbox"
                checked={useLowercase}
                onChange={() => handleCheckboxChange(setUseLowercase, useLowercase)}
                className="w-5 h-5 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500"
              />
              <label
                htmlFor="lowercase"
                className="ml-2 text-md font-medium text-gray-800 cursor-pointer"
              >
                Lowercase (a-z)
              </label>
            </div>

            {/* Checkbox Item */}
            <div className="flex items-center p-3 bg-gray-50 rounded-lg border border-gray-200">
              <input
                id="numbers"
                type="checkbox"
                checked={useNumbers}
                onChange={() => handleCheckboxChange(setUseNumbers, useNumbers)}
                className="w-5 h-5 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500"
              />
              <label
                htmlFor="numbers"
                className="ml-2 text-md font-medium text-gray-800 cursor-pointer"
              >
                Numbers (0-9)
              </label>
            </div>

            {/* Checkbox Item */}
            <div className="flex items-center p-3 bg-gray-50 rounded-lg border border-gray-200">
              <input
                id="symbols"
                type="checkbox"
                checked={useSymbols}
                onChange={() => handleCheckboxChange(setUseSymbols, useSymbols)}
                className="w-5 h-5 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500"
              />
              <label
                htmlFor="symbols"
                className="ml-2 text-md font-medium text-gray-800 cursor-pointer"
              >
                Symbols (!@#$...)
              </label>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
