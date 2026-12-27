#include "cm.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>

using namespace nt;
using namespace nt::cm;

int main() {
    const char* root = std::getenv("NTEMU_ROOT");
    Names names;
    assert(ok(names.load(std::string(root ? root : "rootfs") + "/Windows/System32/l_intl.nls")));
    assert(names.compare(u"école_яλ", u"ÉCOLE_ЯΛ") == 0);
    assert(names.hash(u"école_яλ") == names.hash(u"ÉCOLE_ЯΛ"));
    assert(names.hash(u"ab") == 37 * 'A' + 'B');
    assert(names.compare(u"", u"a") < 0);
    assert(names.compare(u"z", u"a") > 0);
    assert(names.compare(u"ß", u"ss") != 0);
    assert(names.compare(NameView(u"a\0b", 3), NameView(u"A\0c", 3)) < 0);
    // Surrogates are compared as two code units, not folded as a scalar.
    assert(names.compare(u"\U00010400", u"\U00010428") != 0);
    assert(names.compare(u"汉字", u"汉字") == 0);
    assert(names.load("/dev/null") == st::INVALID_IMAGE_FORMAT);
    assert(names.upper(u'é') == u'É');
    std::puts("PASS registry NLS names");
}
