// SPDX-License-Identifier: Apache-2.0
// Build with Realm Core v5.23.9 as in format9_alltypes_README.md.
// Run with a fresh path: ./gen format9_nullable_olddatetime.realm
// The 64-bit null marker in slot 0 of "when" is picked by Realm Core from a
// stack address (ArrayIntNull::choose_random_null), so reruns differ there.
#include <realm.hpp>
#include <realm/group_shared.hpp>
#include <cstdint>
#include <cstdio>

using namespace realm;

// Epoch seconds per row. Row 1 is null. 0 and a negative value make sure
// neither is mistaken for the null marker; the last value needs 64 bits.
static const int64_t seconds[] = {1700000000, 0, 0, -86400, 4102444800};
static const bool is_null[] = {false, true, false, false, false};

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const char* names[] = {"class_Times", "class_ById"};
    {
        SharedGroup sg(argv[1]);
        WriteTransaction wt(sg);
        for (size_t n = 0; n < 2; ++n) {
            auto t = wt.get_group().add_table(names[n]);
            if (n == 1) t->add_column(type_Int, "id");
            auto when = t->add_column(type_OldDateTime, "when", true);
            if (n == 0) t->add_column(type_Int, "id");
            auto fixed = t->add_column(type_OldDateTime, "fixed");
            t->add_empty_row(5);
            for (size_t i = 0; i < 5; ++i) {
                if (is_null[i]) t->set_null(when, i);
                else t->set_olddatetime(when, i, OldDateTime(seconds[i]));
                t->set_int(1 - when, i, i + 1);
                t->set_olddatetime(fixed, i, OldDateTime(int64_t(i) * 3600));
            }
        }
        wt.commit();
    }

    // Check the persisted values independently of the Python parser.
    SharedGroup sg(argv[1]);
    ReadTransaction rt(sg);
    for (size_t n = 0; n < 2; ++n) {
        auto t = rt.get_table(names[n]);
        if (!t || t->size() != 5) return 2;
        for (size_t i = 0; i < t->size(); ++i) {
            if (t->is_null(n, i) != is_null[i]) return 3;
            if (!is_null[i] && t->get_olddatetime(n, i).get_olddatetime() != seconds[i]) return 3;
            if (t->get_int(1 - n, i) != int64_t(i + 1)) return 3;
            if (t->get_olddatetime(2, i).get_olddatetime() != int64_t(i) * 3600) return 3;
        }
        std::printf("%s: verified 5 rows (1700000000, null, 0, -86400, 4102444800)\n", names[n]);
    }
}
