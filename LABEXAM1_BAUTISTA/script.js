/**
 * Student Identity Cipher - Caesar Cipher Implementation
 * 
 * This script implements the Caesar Cipher encryption and decryption
 * using the formulas:
 *   Encryption: E = (X + N) % 26
 *   Decryption: D = (X - N) % 26
 * 
 * Only alphabetic characters are shifted; numbers, spaces, and symbols
 * remain unchanged.
 */

// DOM Elements
const fullNameInput = document.getElementById('fullName');
const yearLevelInput = document.getElementById('yearLevel');
const courseInput = document.getElementById('course');
const keyInput = document.getElementById('key');
const encryptBtn = document.getElementById('encryptBtn');
const decryptBtn = document.getElementById('decryptBtn');
const clearBtn = document.getElementById('clearBtn');
const inputDisplay = document.getElementById('inputDisplay');
const outputDisplay = document.getElementById('outputDisplay');
const errorMsg = document.getElementById('errorMsg');

// State flag to track if output is encrypted (can be decrypted)
let isEncrypted = false;

/**
 * Displays an error message to the user
 * @param {string} message - The error message to display
 */
function showError(message) {
    errorMsg.textContent = message;
    errorMsg.classList.add('show');
}

/**
 * Hides the error message
 */
function hideError() {
    errorMsg.textContent = '';
    errorMsg.classList.remove('show');
}

/**
 * Validates all input fields
 * @returns {boolean} - True if all inputs are valid, false otherwise
 */
function validateInputs() {
    hideError();
    
    const fullName = fullNameInput.value.trim();
    const yearLevel = yearLevelInput.value.trim();
    const course = courseInput.value.trim();
    const key = parseInt(keyInput.value);
    
    // Check for empty fields
    if (!fullName) {
        showError('Please enter your full name.');
        fullNameInput.focus();
        return false;
    }
    
    if (!yearLevel) {
        showError('Please enter your year level.');
        yearLevelInput.focus();
        return false;
    }
    
    if (!course) {
        showError('Please enter your course.');
        courseInput.focus();
        return false;
    }
    
    // Validate key (must be between 1 and 25)
    if (isNaN(key) || key < 1 || key > 25) {
        showError('Key must be a number between 1 and 25.');
        keyInput.focus();
        return false;
    }
    
    return true;
}

/**
 * Combines input fields into the identity plaintext format
 * @returns {string} - Combined plaintext in format: "FULL NAME | YEAR | COURSE"
 */
function getCombinedPlaintext() {
    const fullName = fullNameInput.value.trim();
    const yearLevel = yearLevelInput.value.trim();
    const course = courseInput.value.trim();
    
    return `${fullName} | ${yearLevel} | ${course}`;
}

/**
 * Encrypts a single character using Caesar Cipher
 * Formula: E = (X + N) % 26
 * @param {string} char - Single character to encrypt
 * @param {number} shift - The shift value (key N)
 * @returns {string} - Encrypted character
 */
function encryptChar(char, shift) {
    // Check if uppercase letter (A-Z)
    if (char >= 'A' && char <= 'Z') {
        const x = char.charCodeAt(0) - 65; // Convert to 0-25
        const encrypted = (x + shift) % 26;
        return String.fromCharCode(encrypted + 65);
    }
    // Check if lowercase letter (a-z)
    if (char >= 'a' && char <= 'z') {
        const x = char.charCodeAt(0) - 97; // Convert to 0-25
        const encrypted = (x + shift) % 26;
        return String.fromCharCode(encrypted + 97);
    }
    // Return unchanged for non-letters (numbers, symbols, spaces)
    return char;
}

/**
 * Decrypts a single character using Caesar Cipher
 * Formula: D = (X - N) % 26
 * @param {string} char - Single character to decrypt
 * @param {number} shift - The shift value (key N)
 * @returns {string} - Decrypted character
 */
function decryptChar(char, shift) {
    // Check if uppercase letter (A-Z)
    if (char >= 'A' && char <= 'Z') {
        const x = char.charCodeAt(0) - 65; // Convert to 0-25
        // Add 26 before modulo to handle negative numbers
        const decrypted = ((x - shift) % 26 + 26) % 26;
        return String.fromCharCode(decrypted + 65);
    }
    // Check if lowercase letter (a-z)
    if (char >= 'a' && char <= 'z') {
        const x = char.charCodeAt(0) - 97; // Convert to 0-25
        // Add 26 before modulo to handle negative numbers
        const decrypted = ((x - shift) % 26 + 26) % 26;
        return String.fromCharCode(decrypted + 97);
    }
    // Return unchanged for non-letters (numbers, symbols, spaces)
    return char;
}

/**
 * Encrypts the entire plaintext string
 * @param {string} plaintext - The text to encrypt
 * @param {number} shift - The shift value (key N)
 * @returns {string} - Encrypted ciphertext
 */
function encrypt(plaintext, shift) {
    let result = '';
    for (let i = 0; i < plaintext.length; i++) {
        result += encryptChar(plaintext[i], shift);
    }
    return result;
}

/**
 * Decrypts the entire ciphertext string
 * @param {string} ciphertext - The text to decrypt
 * @param {number} shift - The shift value (key N)
 * @returns {string} - Decrypted plaintext
 */
function decrypt(ciphertext, shift) {
    let result = '';
    for (let i = 0; i < ciphertext.length; i++) {
        result += decryptChar(ciphertext[i], shift);
    }
    return result;
}

/**
 * Safely displays text using textContent (prevents XSS)
 * @param {HTMLElement} element - The DOM element to update
 * @param {string} text - The text to display
 */
function safeDisplay(element, text) {
    // Using textContent instead of innerHTML to prevent XSS attacks
    element.textContent = text;
}

/**
 * Handles the encryption button click
 */
function handleEncrypt() {
    if (!validateInputs()) {
        return;
    }
    
    const plaintext = getCombinedPlaintext();
    const key = parseInt(keyInput.value);
    const ciphertext = encrypt(plaintext, key);
    
    safeDisplay(inputDisplay, plaintext);
    safeDisplay(outputDisplay, ciphertext);
    isEncrypted = true; // Mark as encrypted, can be decrypted once
}

/**
 * Handles the decryption button click
 */
function handleDecrypt() {
    hideError();
    
    // Check if there's encrypted content to decrypt
    if (!isEncrypted) {
        showError('Nothing to decrypt. Please encrypt first.');
        return;
    }
    
    // Get the ciphertext from the output display
    const ciphertext = outputDisplay.textContent.trim();
    
    // Validate key (must be between 1 and 25)
    const key = parseInt(keyInput.value);
    if (isNaN(key) || key < 1 || key > 25) {
        showError('Key must be a number between 1 and 25.');
        keyInput.focus();
        return;
    }
    
    const decryptedText = decrypt(ciphertext, key);
    
    // Input stays the same (original plaintext), only output changes
    safeDisplay(outputDisplay, decryptedText);
    isEncrypted = false; // Already decrypted, can't decrypt again
}

/**
 * Handles the clear button click
 */
function handleClear() {
    fullNameInput.value = '';
    yearLevelInput.value = '';
    courseInput.value = '';
    keyInput.value = '3';
    inputDisplay.textContent = '';
    outputDisplay.textContent = '';
    hideError();
    isEncrypted = false; // Reset state
    fullNameInput.focus();
}

// Event Listeners
encryptBtn.addEventListener('click', handleEncrypt);
decryptBtn.addEventListener('click', handleDecrypt);
clearBtn.addEventListener('click', handleClear);

// Allow Enter key to trigger encryption
document.addEventListener('keydown', function(event) {
    if (event.key === 'Enter') {
        handleEncrypt();
    }
});

// Initialize with focus on first input
fullNameInput.focus();
