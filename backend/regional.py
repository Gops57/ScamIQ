import unicodedata


REGIONAL_SCAM_PHRASES = {
    "hindi": [
        "your account will be blocked",
        "click here to claim",
        "otp share karo",
        "immediate payment required",
        "verify karke paise bhejo",
        "prize lene ke liye click karo",
        "ब्लॉक",
        "क्लिक करें",
        "ओटीपी शेयर",
        "इनाम",
        "खाता ब्लॉक",
        "अभी क्लिक",
    ],
    "tamil": [
        "your account will be blocked",
        "click here to claim",
        "otp share pannunga",
        "immediate payment required",
        "award claim panna click pannunga",
        "bank details share pannunga",
        "முடக்",
        "கிளிக்",
        "ஓடிபி",
        "பரிசு",
    ],
    "telugu": [
        "your account will be blocked",
        "click here to claim",
        "otp share cheyandi",
        "immediate payment required",
        "prize claim cheyyadaniki click cheyandi",
        "bank details share cheyandi",
        "బ్లాక్",
        "క్లిక్ చేయ",
        "ఓటీపీ",
        "బహుమతి",
    ],
    "kannada": [
        "your account will be blocked",
        "click here to claim",
        "otp share madi",
        "immediate payment required",
        "prize claim madalu click madi",
        "bank details share madi",
        "ಬ್ಲಾಕ್",
        "ಕ್ಲಿಕ್ ಮಾಡ",
        "ಒಟಿಪಿ",
        "ಬಹುಮಾನ",
    ],
    "malayalam": [
        "your account will be blocked",
        "click here to claim",
        "otp share cheyyuka",
        "immediate payment required",
        "prasadam claim cheyyan click cheyyuka",
        "bank details share cheyyuka",
        "ബ്ലോക്ക്",
        "ക്ലിക്ക് ചെയ്യ",
        "ഒടിപി",
        "സമ്മാനം",
    ],
    "code_mixed": [
        "aagum",
        "aagidum",
        "verify",
        "kyc",
        "otp share",
        "click here",
        "block aagi",
        "prize",
        "lottery",
        "urgent",
    ],
}


def detect_script(text):
    counts = {
        "hindi": sum("\u0900" <= char <= "\u097f" for char in text),
        "tamil": sum("\u0b80" <= char <= "\u0bff" for char in text),
        "telugu": sum("\u0c00" <= char <= "\u0c7f" for char in text),
        "kannada": sum("\u0c80" <= char <= "\u0cff" for char in text),
        "malayalam": sum("\u0d00" <= char <= "\u0d7f" for char in text),
    }

    language = max(counts, key=counts.get)
    if counts[language] < 3:
        return "none"
    return language


def regional_hits(text):
    def normalize(text):
        normalized = unicodedata.normalize("NFC", text)
        return "".join(
            char.lower()
            if "LATIN" in unicodedata.name(char, "")
            else char
            for char in normalized
        )

    normalized_text = normalize(text)
    language = detect_script(text)
    matches = []

    if language != "none":
        for phrase in REGIONAL_SCAM_PHRASES[language]:
            normalized_phrase = normalize(phrase)
            if normalized_phrase in normalized_text and phrase not in matches:
                matches.append(phrase)

    for phrase in REGIONAL_SCAM_PHRASES["code_mixed"]:
        normalized_phrase = normalize(phrase)
        if normalized_phrase in normalized_text and phrase not in matches:
            matches.append(phrase)

    return matches
