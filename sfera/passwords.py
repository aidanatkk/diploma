import unicodedata


PASSWORD_HINT = 'Use 8–256 characters with a letter, a digit and a special character.'


def valid_new_password(value):
    value = unicodedata.normalize('NFC', value)
    return (8 <= len(value) <= 256 and any(c.isalpha() for c in value)
            and any(c.isdecimal() for c in value)
            and any(unicodedata.category(c)[0] in 'PS' for c in value))
