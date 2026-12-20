// SPDX-License-Identifier: Apache-2.0
// Build with Realm Core v5.23.9 as in format9_alltypes_README.md.
// Run with a fresh path: ./gen format9_nullable_bool.realm
#include <realm.hpp>
#include <realm/group_shared.hpp>
#include <cstdio>

using namespace realm;

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const char* names[] = {"class_Flags", "class_ById"};
    const int expected[] = {1, -1, 0, 1, 0};  // -1 denotes null in this test only
    {
        SharedGroup sg(argv[1]);
        WriteTransaction wt(sg);
        for (size_t n = 0; n < 2; ++n) {
            auto t = wt.get_group().add_table(names[n]);
            if (n == 1) t->add_column(type_Int, "id");
            auto flag = t->add_column(type_Bool, "flag", true);
            if (n == 0) t->add_column(type_Int, "id");
            auto active = t->add_column(type_Bool, "active");
            t->add_empty_row(5);
            for (size_t i = 0; i < 5; ++i) {
                if (expected[i] < 0) t->set_null(flag, i);
                else t->set_bool(flag, i, expected[i] != 0);
                t->set_int(1 - flag, i, i + 1);
                t->set_bool(active, i, i % 2 != 0);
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
            int value = t->is_null(n, i) ? -1 : int(t->get_bool(n, i));
            if (value != expected[i] || t->get_int(1 - n, i) != int(i + 1)
                || t->get_bool(2, i) != (i % 2 != 0)) return 3;
        }
        std::printf("%s: verified 5 rows (true, null, false, true, false)\n", names[n]);
    }
}
