CXX = g++
CXXFLAGS = -std=c++11 -Wall -pthread

TARGET = ip_scanner
SRC = ip_scanner.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)
