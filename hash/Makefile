CXX = g++
CXXFLAGS = -std=c++11 -Wall
LDFLAGS = -lcryptopp

all: hash_calc

hash_calc: main.cpp
	$(CXX) $(CXXFLAGS) main.cpp -o hash_calc $(LDFLAGS)

clean:
	rm -f hash_calc
