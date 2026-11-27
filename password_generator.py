import secrets
import string


def generate_password(length=16, use_upper=True, use_lower=True,
                      use_digits=True, use_symbols=True):
    """Generate a password using Python's cryptographically secure secrets module."""
    groups = []

    if use_upper:
        groups.append(string.ascii_uppercase)
    if use_lower:
        groups.append(string.ascii_lowercase)
    if use_digits:
        groups.append(string.digits)
    if use_symbols:
        groups.append("!@#$%^&*()-_=+[]{};:,.?/")

    if length < 1:
        raise ValueError("Password length must be at least 1.")
    if not groups:
        raise ValueError("Select at least one character type.")
    if length < len(groups):
        raise ValueError(
            f"Length must be at least {len(groups)} to include every selected type."
        )

    # Ensure at least one character from each selected group.
    password_chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    password_chars.extend(
        secrets.choice(alphabet) for _ in range(length - len(password_chars))
    )

    # Securely shuffle the characters.
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


def ask_yes_no(prompt, default=True):
    suffix = " [Y/n]: " if default else " [y/N]: "
    answer = input(prompt + suffix).strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def main():
    print("\n=== Python Password Generator ===")
    try:
        raw_length = input("Password length (default 16): ").strip()
        length = int(raw_length) if raw_length else 16

        upper = ask_yes_no("Include uppercase letters?", True)
        lower = ask_yes_no("Include lowercase letters?", True)
        digits = ask_yes_no("Include numbers?", True)
        symbols = ask_yes_no("Include special characters?", True)

        password = generate_password(length, upper, lower, digits, symbols)
        print("\nGenerated password:")
        print(password)
        print("\nKeep it private and store it in a trusted password manager.")
    except ValueError as error:
        print(f"Input error: {error}")


if __name__ == "__main__":
    main()
