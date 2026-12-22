import getpass
import string


def assess_password(value: str) -> tuple[int, int]:
    groups = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(c in string.punctuation for c in value),
    )
    return len(value), sum(groups)


def main():
    value = getpass.getpass("Enter a password to assess locally (input hidden): ")
    length, group_count = assess_password(value)
    print("Length:", length)
    print("Character groups used:", group_count, "/ 4")
    if length >= 14 and group_count >= 3:
        print("Basic heuristic: stronger candidate; use a unique password and MFA.")
    else:
        print("Basic heuristic: improve length and uniqueness; consider a password manager.")
    print("Note: this is a simple heuristic, not a breach check or cryptographic strength proof.")


if __name__ == "__main__":
    main()
