import unittest

from tools.password_audit import assess_password


class PasswordAuditTests(unittest.TestCase):
    def test_counts_all_character_groups(self):
        length, group_count = assess_password("LongPassword123!")

        self.assertEqual(length, 16)
        self.assertEqual(group_count, 4)

    def test_counts_lowercase_only(self):
        length, group_count = assess_password("lowercase")

        self.assertEqual(length, 9)
        self.assertEqual(group_count, 1)


if __name__ == "__main__":
    unittest.main()
