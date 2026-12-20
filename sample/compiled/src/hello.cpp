// hello.cpp -- C++ sample source, really compiled by g++ into ELF64 (with C++ symbol / exception table / vtable clues)
#include <iostream>
#include <vector>
#include <string>
#include <numeric>

struct Box {
    virtual ~Box() {}
    virtual int value() const { return 42; }
};

int main(int argc, char **) {
    std::vector<int> v = {3, 1, 4, 1, 5};
    Box b;
    std::string tag = "rvsite-cpp-sample";
    std::cout << tag << " argc=" << argc
              << " sum=" << std::accumulate(v.begin(), v.end(), 0)
              << " box=" << b.value() << std::endl;
    return 0;
}
