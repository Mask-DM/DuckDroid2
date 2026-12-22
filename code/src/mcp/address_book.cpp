// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/address_book.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <utility>

#include "mcp/arguments.hpp"
#include "mcp/format.hpp"
#include "mcp/load_image.hpp"

namespace duckemu::mcp
{
namespace
{

// A string with no NUL within this many bytes is reported as cut.
constexpr size_t kMaxCString = 4096;
// How far back the start of an enclosing string is looked for.
constexpr size_t kMaxEnclosing = 512;
constexpr size_t kMaxValues = 256;
constexpr size_t kMaxBytes = 65536;
constexpr size_t kHintBytes = 256;
// How many modules an error lists before saying how many more there are.
constexpr size_t kMaxKnown = 40;
// How many bytes of each world's view a disagreement shows.
constexpr size_t kDifferingBytes = 32;

std::string hexBytes(const std::vector<uint8_t> &data, size_t from, size_t count)
{
	std::string out;
	for (size_t i = from; i < data.size() && i - from < count; ++i)
	{
		if (!out.empty())
		{
			out += ' ';
		}
		char pair[4];
		std::snprintf(pair, sizeof(pair), "%02x", data[i]);
		out += pair;
	}
	return out;
}

uint64_t littleEndian(const std::vector<uint8_t> &data, size_t at, size_t width)
{
	uint64_t value = 0;
	for (size_t i = 0; i < width; ++i)
	{
		value |= static_cast<uint64_t>(data[at + i]) << (8 * i);
	}
	return value;
}

// True when the bytes read as text: printable, or one of the three common
// whitespace characters.
bool readsAsText(const std::string &text)
{
	if (text.empty())
	{
		return false;
	}
	return std::all_of(text.begin(), text.end(), [](char ch) {
		const auto byte = static_cast<unsigned char>(ch);
		return (byte >= 0x20 && byte < 0x7f) || byte == '\t' || byte == '\n' || byte == '\r';
	});
}

// The defined symbol of `module` holding `offset`: its name and the distance
// from its start. A symbol with a size holds [value, value + size); one
// without holds its address alone. Nullopt when none does.
std::optional<std::pair<std::string, uint64_t> > symbolAt(const Module &module, uint64_t offset)
{
	const std::string *best = nullptr;
	uint64_t best_value = 0;
	uint64_t best_size = 0;
	for (const auto &[name, value_and_size] : module.symbols)
	{
		const uint64_t value = value_and_size.first;
		if (value <= offset && (best == nullptr || value > best_value))
		{
			best = &name;
			best_value = value;
			best_size = value_and_size.second;
		}
	}
	if (best == nullptr || (best_size > 0 ? offset - best_value >= best_size : offset != best_value))
	{
		return std::nullopt;
	}
	return std::make_pair(*best, offset - best_value);
}

// The first clause of a source for the places where every address repeats
// it; dd_fact_list and dd_fact_get give it whole.
std::string shortSource(const std::string &source)
{
	// Up to the first full stop or newline, whichever comes first (npos is
	// the largest size_t, so the smaller of the two is the one that is
	// there). The full stop is searched for as the character it is, three
	// bytes: byte by byte, "。" is e3 80 82, and any character holding one of
	// those bytes would end the clause half way through itself.
	const size_t clause = std::min(source.find('\n'), source.find("。"));
	std::string out = source.substr(0, clause);
	const size_t cut = 72;
	if (out.size() > cut)
	{
		// Whole characters only: the last one may end past the cut.
		size_t end = 0;
		while (end < cut)
		{
			const size_t width = utf8Length(out, end);
			if (width == 0 || end + width > cut)
			{
				break;
			}
			end += width;
		}
		out = out.substr(0, end) + "…";
	}
	else if (clause < source.size())
	{
		out += "…";
	}
	return out;
}

// The modules a caller may have meant, as (world, name, base, span): the
// first kMaxKnown, and how many more there are.
Json knownModules(const std::vector<const Module *> &modules)
{
	Json known = Json::array();
	for (const Module *module : modules)
	{
		if (known.size() == kMaxKnown)
		{
			break;
		}
		known.push_back(Json{ { "world", module->world },
			{ "name", module->name },
			{ "base", hexOf(module->base) },
			{ "span", hexOf(module->span) } });
	}
	Json out = Json{ { "modules", std::move(known) } };
	if (modules.size() > kMaxKnown)
	{
		out["more"] = modules.size() - kMaxKnown;
	}
	return out;
}

} // namespace

// Evaluates an address expression. One instance per expression. Outside the
// unnamed namespace: AddressBook names it a friend.
class Evaluator
{
    public:
	Evaluator(const AddressBook &book, const std::string &text)
		: book_(book)
		, text_(text)
	{
	}

	Outcome<Value> run()
	{
		step();
		Outcome<Value> value = parseOr();
		if (!value.ok())
		{
			return value;
		}
		if (error_.has_value())
		{
			return error_.value();
		}
		if (token_.kind != Token::Kind::End)
		{
			return fail(Code::BadExpression, "unexpected " + shown() + " after the expression",
				Json{ { "at", token_.at } });
		}
		return value;
	}

    private:
	struct Token
	{
		enum class Kind
		{
			End,
			Number,
			Word,   // a module name, or "index"
			Fact,   // $name
			World,  // @world, up to the colon
			Op,
			Left,
			Right,
			Comma,
			Bang,
		};
		Kind kind = Kind::End;
		std::string text;
		uint64_t number = 0;
		size_t at = 0;
	};

	using Step = Outcome<Value> (Evaluator::*)();

	std::string shown() const
	{
		switch (token_.kind)
		{
		case Token::Kind::End:
			return "the end of the expression";
		case Token::Kind::World:
			return "'@" + token_.text + ":'";
		default:
			return "'" + token_.text + "'";
		}
	}

	void step()
	{
		if (error_.has_value())
		{
			return;
		}
		while (at_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[at_])) != 0)
		{
			++at_;
		}
		token_ = Token{};
		token_.at = at_;
		if (at_ >= text_.size())
		{
			return;
		}
		const auto ch = static_cast<unsigned char>(text_[at_]);
		if (std::isdigit(ch) != 0)
		{
			lexNumber();
			return;
		}
		if (ch == '$')
		{
			lexName(Token::Kind::Fact);
			return;
		}
		if (ch == '@')
		{
			lexWorld();
			return;
		}
		if (std::isalpha(ch) != 0 || ch == '_')
		{
			lexName(Token::Kind::Word);
			return;
		}
		const size_t start = at_;
		switch (ch)
		{
		case '(':
			token_.kind = Token::Kind::Left;
			++at_;
			break;
		case ')':
			token_.kind = Token::Kind::Right;
			++at_;
			break;
		case ',':
			token_.kind = Token::Kind::Comma;
			++at_;
			break;
		case '!':
			token_.kind = Token::Kind::Bang;
			++at_;
			break;
		case '+':
		case '-':
		case '*':
		case '/':
		case '%':
		case '&':
		case '|':
		case '^':
		case '~':
			token_.kind = Token::Kind::Op;
			++at_;
			break;
		case '<':
		case '>':
			// A shift is two characters; one alone is a typo.
			if (at_ + 1 < text_.size() && text_[at_ + 1] == text_[at_])
			{
				token_.kind = Token::Kind::Op;
				at_ += 2;
			}
			else
			{
				error_ = fail(Code::BadExpression,
					std::string("a lone '") + text_[at_] + "': a shift is written << or >>",
					Json{ { "at", at_ } });
			}
			break;
		default:
			error_ = fail(Code::BadExpression,
				std::string("character '") + text_[at_] +
					"' does not start anything an address expression is made of",
				Json{ { "at", at_ } });
			return;
		}
		token_.text = text_.substr(start, at_ - start);
	}

	void lexNumber()
	{
		const size_t start = at_;
		const bool hex = text_.compare(at_, 2, "0x") == 0 || text_.compare(at_, 2, "0X") == 0;
		if (hex)
		{
			at_ += 2;
		}
		while (at_ < text_.size())
		{
			const auto ch = static_cast<unsigned char>(text_[at_]);
			const bool digit = std::isdigit(ch) != 0 || (hex && std::isxdigit(ch) != 0);
			if (!digit)
			{
				break;
			}
			++at_;
		}
		token_.kind = Token::Kind::Number;
		token_.text = text_.substr(start, at_ - start);
		// A number with a letter or an underscore glued to it was mistyped:
		// "0x12345g", "123abc". It is refused as the number it meant to
		// be, not read as a number followed by a name.
		if (at_ < text_.size())
		{
			const auto after = static_cast<unsigned char>(text_[at_]);
			if (std::isalnum(after) != 0 || after == '_')
			{
				while (at_ < text_.size() &&
				       (std::isalnum(static_cast<unsigned char>(text_[at_])) != 0 || text_[at_] == '_'))
				{
					++at_;
				}
				error_ = fail(Code::BadNumber,
					"'" + text_.substr(start, at_ - start) + "' is not an unsigned 64-bit integer",
					Json{ { "text", text_.substr(start, at_ - start) }, { "at", start } });
				return;
			}
		}
		const auto value = parseUnsigned(token_.text);
		if (!value.has_value())
		{
			error_ = fail(Code::BadNumber, "'" + token_.text + "' is not an unsigned 64-bit integer",
				Json{ { "text", token_.text }, { "at", start } });
			return;
		}
		token_.number = value.value();
	}

	// A name from the current character on: letters, digits, '_', '.'. A
	// fact name starts behind its '$'. Two pluses in a row belong to the
	// name (libstdc++.so); one plus is followed by the offset ("lib+0x10").
	void lexName(Token::Kind kind)
	{
		at_ = kind == Token::Kind::Fact ? at_ + 1 : at_;
		const size_t start = at_;
		while (at_ < text_.size())
		{
			const auto ch = static_cast<unsigned char>(text_[at_]);
			if (ch == '+' && at_ + 1 < text_.size() && text_[at_ + 1] == '+')
			{
				at_ += 2;
				continue;
			}
			if (std::isalnum(ch) == 0 && ch != '_' && ch != '.')
			{
				break;
			}
			++at_;
		}
		token_.kind = kind;
		token_.text = text_.substr(start, at_ - start);
		if (token_.text.empty())
		{
			error_ = fail(Code::BadExpression,
				kind == Token::Kind::Fact ? "a '$' must be followed by a fact name" :
							    "a name must not be empty",
				Json{ { "at", start } });
		}
	}

	void lexWorld()
	{
		const size_t colon = text_.find(':', at_);
		if (colon == std::string::npos)
		{
			error_ = fail(Code::BadExpression, "an '@' starts a world and must end with ':'",
				Json{ { "at", at_ } });
			at_ = text_.size();
			return;
		}
		token_.kind = Token::Kind::World;
		token_.text = text_.substr(at_ + 1, colon - at_ - 1);
		at_ = colon + 1;
		if (token_.text.empty())
		{
			error_ = fail(Code::BadExpression, "an '@' must be followed by a world name and ':'",
				Json{ { "at", colon } });
		}
	}

	// Consumes `kind`, or records what was found instead.
	bool expect(Token::Kind kind, const char *what)
	{
		if (error_.has_value())
		{
			return false;
		}
		if (token_.kind != kind)
		{
			error_ = fail(Code::BadExpression, std::string("expected ") + what + ", found " + shown(),
				Json{ { "at", token_.at } });
			return false;
		}
		step();
		return !error_.has_value();
	}

	bool atOperator(const char *operators, size_t width) const
	{
		return token_.kind == Token::Kind::Op && token_.text.size() == width &&
		       std::strchr(operators, token_.text[0]) != nullptr;
	}

	Outcome<Value> parseOr()
	{
		return parseBinary(&Evaluator::parseXor, "|", 1);
	}
	Outcome<Value> parseXor()
	{
		return parseBinary(&Evaluator::parseAnd, "^", 1);
	}
	Outcome<Value> parseAnd()
	{
		return parseBinary(&Evaluator::parseShift, "&", 1);
	}
	Outcome<Value> parseShift()
	{
		return parseBinary(&Evaluator::parseAdd, "<>", 2);
	}
	Outcome<Value> parseAdd()
	{
		return parseBinary(&Evaluator::parseMul, "+-", 1);
	}
	Outcome<Value> parseMul()
	{
		return parseBinary(&Evaluator::parseUnary, "*/%", 1);
	}

	Outcome<Value> parseBinary(Step next, const char *operators, size_t width)
	{
		Outcome<Value> left = (this->*next)();
		if (!left.ok())
		{
			return left;
		}
		while (!error_.has_value() && atOperator(operators, width))
		{
			const std::string op = token_.text;
			step();
			Outcome<Value> right = (this->*next)();
			if (!right.ok())
			{
				return right;
			}
			Outcome<Value> combined = apply(left.value(), op, right.value());
			if (!combined.ok())
			{
				return combined;
			}
			left = combined.value();
		}
		return left;
	}

	Outcome<Value> parseUnary()
	{
		if (atOperator("-~", 1))
		{
			const std::string op = token_.text;
			step();
			Outcome<Value> value = parseUnary();
			if (!value.ok())
			{
				return value;
			}
			if (value.value().is_address)
			{
				return fail(Code::MixedUnits, "a prefix " + op + " needs a number, not an address");
			}
			const uint64_t number = value.value().number;
			return Value{ op == "-" ? ~number + 1 : ~number, false, "", "" };
		}
		return parsePrimary();
	}

	Outcome<Value> parsePrimary()
	{
		if (error_.has_value())
		{
			return error_.value();
		}
		std::string world;
		if (token_.kind == Token::Kind::World)
		{
			world = token_.text;
			step();
			if (error_.has_value())
			{
				return error_.value();
			}
		}

		switch (token_.kind)
		{
		case Token::Kind::Number:
		{
			const uint64_t number = token_.number;
			step();
			// A bare number is a number; behind a world it is an address of
			// that world and must be inside one of its modules.
			if (world.empty())
			{
				return Value{ number, false, "", "" };
			}
			return book_.locate(world, number);
		}
		case Token::Kind::Left:
		{
			step();
			Outcome<Value> inner = parseOr();
			if (!inner.ok() || !expect(Token::Kind::Right, "')'"))
			{
				return inner;
			}
			return inner;
		}
		case Token::Kind::Fact:
		{
			const std::string name = token_.text;
			const size_t end_of_name = at_;
			step();
			// "@world:$fact" is the fact's place in that world.
			Outcome<Value> value = book_.fact(name);
			if (value.ok() && !world.empty())
			{
				const Value &fact = value.value();
				if (!fact.is_address)
				{
					// A number behind a world prefix is an address of that
					// world, and is found in one of its modules or not at all.
					Outcome<Value> located = book_.eval("@" + world + ":" + hexOf(fact.number));
					if (!located.ok())
					{
						return located.error();
					}
					value = located.value();
				}
				else
				{
					if (!fact.world.empty() && fact.world != world)
					{
						return fail(Code::OtherWorld, "fact '" + name + "' is a place of world '" + fact.world +
							"', not of '" + world + "'");
					}
					Value placed = fact;
					placed.world = world;
					value = placed;
				}
			}
			return glued(value, end_of_name);
		}
		case Token::Kind::Word:
		{
			const std::string word = token_.text;
			const size_t end_of_name = at_;
			step();
			if (error_.has_value())
			{
				return error_.value();
			}
			if (word == "index" && token_.kind == Token::Kind::Left)
			{
				return parseIndex();
			}
			if (word == "bias" && token_.kind == Token::Kind::Left)
			{
				return parseBias();
			}
			if (token_.kind == Token::Kind::Bang)
			{
				step();
				if (token_.kind != Token::Kind::Word)
				{
					return fail(Code::BadExpression, "expected a symbol name after '" + word + "!'",
						Json{ { "at", token_.at } });
				}
				const std::string symbol = token_.text;
				const size_t end_of_symbol = at_;
				step();
				return glued(book_.symbolAddress(world, word, symbol), end_of_symbol);
			}
			// A module name on its own is its base; what follows it is
			// either its offset, glued to it, or arithmetic.
			return glued(book_.moduleAddress(world, word, 0), end_of_name);
		}
		default:
			return fail(Code::BadExpression,
				"expected a number, $fact, module+offset, module!symbol, @world:… or (…), found " +
					shown(),
				Json{ { "at", token_.at } });
		}
	}

	// index(base, i, size): the i-th entry of a table that starts at base.
	// The base is an address (the entry is one too) or a number (a table
	// inside a blob that is read as numbers).
	Outcome<Value> parseIndex()
	{
		step();
		Outcome<Value> base = parseOr();
		if (!base.ok() || !expect(Token::Kind::Comma, "','"))
		{
			return base;
		}
		Outcome<Value> index = parseOr();
		if (!index.ok() || !expect(Token::Kind::Comma, "','"))
		{
			return index;
		}
		Outcome<Value> size = parseOr();
		if (!size.ok() || !expect(Token::Kind::Right, "')'"))
		{
			return size;
		}
		if (index.value().is_address || size.value().is_address)
		{
			return fail(Code::MixedUnits, "index(base, i, size) takes a base and two numbers");
		}
		Outcome<Value> scaled = apply(index.value(), "*", size.value());
		if (!scaled.ok())
		{
			return scaled;
		}
		return apply(base.value(), "+", scaled.value());
	}

	// "libdemo_64.so+0x165e8", "$bridge+0x10", "libc.so!fork+0x10": a name
	// and a number written without a space are one address. Written with
	// spaces, "a + 1", it is arithmetic like any other and goes left to
	// right: without this rule "a+1 - b+2" would be "(a + 1 - b) + 2", a
	// different place than the one written. `end_of_name` is where the name
	// ends in the text, and the token current then is what follows it: the
	// '+' must start right there.
	Outcome<Value> glued(const Outcome<Value> &base, size_t end_of_name)
	{
		if (!base.ok() || token_.kind != Token::Kind::Op || token_.text != "+" || token_.at != end_of_name ||
		    token_.at + 1 >= text_.size() ||
		    std::isdigit(static_cast<unsigned char>(text_[token_.at + 1])) == 0)
		{
			return base;
		}
		step();
		if (error_.has_value())
		{
			return error_.value();
		}
		const uint64_t number = token_.number;
		step();
		return apply(base.value(), "+", Value{ number, false, "", "" });
	}

	// bias(pointer, module!symbol): the base the module has when `pointer`,
	// an address as some run printed it, is that symbol. It is how a load
	// bias is taken from evidence instead of from another process's maps.
	Outcome<Value> parseBias()
	{
		step();
		Outcome<Value> pointer = parseOr();
		if (!pointer.ok() || !expect(Token::Kind::Comma, "','"))
		{
			return pointer;
		}
		Outcome<Value> place = parseOr();
		if (!place.ok() || !expect(Token::Kind::Right, "')'"))
		{
			return place;
		}
		if (pointer.value().is_address || !place.value().is_address)
		{
			return fail(Code::MixedUnits, "bias(pointer, module!symbol) takes a number and an address");
		}
		if (pointer.value().number < place.value().number)
		{
			return fail(Code::Negative, hexOf(pointer.value().number) + " lies before " +
				place.value().module + "+" + hexOf(place.value().number) +
				": it is not a pointer into that module");
		}
		// An IFUNC's value is its resolver's address; a pointer to it at run
		// time is one of its implementations, and the difference between the
		// two is no base, though nothing in the number says so. Which
		// implementation a pointer is is not in the symbol table: it is in
		// the resolver's code, so it comes as a fact that says so. (A list of
		// symbols whose names hold the IFUNC's name was tried here and was
		// wrong: for strcpy it named __strcpy_chk, another function.)
		const std::string resolver = book_.ifuncAt(place.value());
		if (!resolver.empty())
		{
			return fail(Code::BiasIfunc,
				"'" + place.value().module + "!" + resolver + "' is an IFUNC: its value is the resolver's "
				"address, and a pointer to it at run time is one of its implementations, so their "
				"difference is no base. Name the implementation the pointer is: the module's offset "
				"of it, read from the resolver's code and kept as a fact with its source; or take "
				"the base from a pointer to a symbol that is no IFUNC",
				Json{ { "module", place.value().module },
					{ "symbol", resolver },
					{ "resolver", hexOf(place.value().number) },
					{ "pointer", hexOf(pointer.value().number) } });
		}
		return Value{ pointer.value().number - place.value().number, false, "", "" };
	}

	Outcome<Value> apply(const Value &a, const std::string &op, const Value &b) const
	{
		const bool is_add = op == "+" || op == "-";
		if (a.is_address || b.is_address)
		{
			// An address moves by a number through + and -; two addresses
			// of one module give a distance through -. Anything else would
			// combine two different meanings.
			if (is_add && a.is_address != b.is_address)
			{
				// "4 + a" is "a + 4"; "4 - a" is nothing.
				if (!a.is_address)
				{
					if (op == "-")
					{
						return fail(Code::MixedUnits, "a number does not take an address through -: " +
							hexOf(a.number) + " - " + b.module + "+" + hexOf(b.number));
					}
					return apply(b, "+", a);
				}
				Value out = a;
				if (op == "+")
				{
					if (b.number > UINT64_MAX - a.number)
					{
						return fail(Code::Overflow, hexOf(a.number) + " + " + hexOf(b.number) +
							" does not fit in 64 bits");
					}
					out.number = a.number + b.number;
				}
				else
				{
					if (b.number > a.number)
					{
						return fail(Code::BeforeModule, hexOf(a.number) + " - " + hexOf(b.number) +
							" would lie before the start of " + a.module);
					}
					out.number = a.number - b.number;
				}
				return out;
			}
			const bool same_place = a.module == b.module &&
				(a.world.empty() || b.world.empty() || a.world == b.world);
			if (op == "-" && a.is_address && b.is_address && same_place)
			{
				if (b.number > a.number)
				{
					return fail(Code::NegativeDistance, hexOf(a.number) + " is before " + hexOf(b.number) +
						" in " + a.module);
				}
				return Value{ a.number - b.number, false, "", "" };
			}
			return fail(Code::MixedUnits,
				std::string("an address takes a number through + and -, and another address of the same "
					"module through -; here ") +
					(a.is_address ? "an address" : "a number") + " " + op + " " +
					(b.is_address ? "an address" : "a number"),
				Json{ { "operator", op }, { "module_a", a.module }, { "module_b", b.module } });
		}

		uint64_t x = a.number;
		const uint64_t y = b.number;
		if (op == "+")
		{
			if (y > UINT64_MAX - x)
			{
				return fail(Code::Overflow, hexOf(x) + " + " + hexOf(y) + " does not fit in 64 bits");
			}
			return Value{ x + y, false, "", "" };
		}
		if (op == "-")
		{
			if (y > x)
			{
				return fail(Code::Negative, hexOf(x) + " - " + hexOf(y) + " is below zero");
			}
			return Value{ x - y, false, "", "" };
		}
		if (op == "*")
		{
			if (x != 0 && y > UINT64_MAX / x)
			{
				return fail(Code::Overflow, hexOf(x) + " * " + hexOf(y) + " does not fit in 64 bits");
			}
			return Value{ x * y, false, "", "" };
		}
		if (op == "/" || op == "%")
		{
			if (y == 0)
			{
				return fail(Code::DivideByZero, "division by zero");
			}
			return Value{ op == "/" ? x / y : x % y, false, "", "" };
		}
		if (op == "<<")
		{
			if (y >= 64 || (x << y) >> y != x)
			{
				return fail(Code::Overflow, hexOf(x) + " << " + hexOf(y) + " does not fit in 64 bits");
			}
			return Value{ x << y, false, "", "" };
		}
		if (op == ">>")
		{
			return Value{ y >= 64 ? 0 : x >> y, false, "", "" };
		}
		if (op == "&")
		{
			return Value{ x & y, false, "", "" };
		}
		if (op == "|")
		{
			return Value{ x | y, false, "", "" };
		}
		return Value{ x ^ y, false, "", "" };
	}

	const AddressBook &book_;
	std::string text_;
	size_t at_ = 0;
	Token token_;
	std::optional<ToolError> error_;
};

// --- facts

Outcome<Json> AddressBook::addModule(const Json &fields)
{
	Module module;
	const Outcome<std::string> world = requireText(fields, "world");
	if (!world.ok())
	{
		return world.error();
	}
	const Outcome<std::string> name = requireText(fields, "name");
	if (!name.ok())
	{
		return name.error();
	}
	const Outcome<std::string> source = requireText(fields, "source");
	if (!source.ok())
	{
		return source.error();
	}
	bool replace = false;
	const auto replace_field = fields.find("replace");
	if (replace_field != fields.end())
	{
		if (!replace_field->is_boolean())
		{
			return fail(Code::BadArgument, "field 'replace' is true or false", Json{ { "replace", *replace_field } });
		}
		replace = replace_field->get<bool>();
	}
	// "symbols_from" is for a module mapped without a file: one with a file
	// has the table of that file.
	const Outcome<std::optional<std::string>> symbols_from_given = optionalText(fields, "symbols_from");
	const Outcome<std::optional<std::string>> file_given = optionalText(fields, "file");
	const Outcome<std::optional<std::string>> file_kind_given = optionalText(fields, "file_kind");
	if (!symbols_from_given.ok())
	{
		return symbols_from_given.error();
	}
	if (!file_given.ok())
	{
		return file_given.error();
	}
	if (!file_kind_given.ok())
	{
		return file_kind_given.error();
	}
	const std::optional<std::string> symbols_from = symbols_from_given.value();
	const std::optional<std::string> file = file_given.value();
	const std::optional<std::string> file_kind = file_kind_given.value();
	if (symbols_from.has_value() && file.has_value())
	{
		return fail(Code::BadArgument,
			"a module with a 'file' has the table of that file; 'symbols_from' is for a module "
			"mapped without one",
			Json{ { "name", name.value() }, { "world", world.value() } });
	}
	const Outcome<uint64_t> base = numberField(fields, "base");
	if (!base.ok())
	{
		return base.error();
	}
	module.world = world.value();
	module.name = name.value();
	module.source = source.value();
	module.base = base.value();

	std::shared_ptr<LoadImage> image;
	if (file_kind.has_value() && !file.has_value())
	{
		return fail(Code::BadArgument, "field 'file_kind' says what a module's file holds; give 'file' too");
	}
	if (file.has_value())
	{
		// "file_kind" and not "kind": dd_fact_set already uses "kind" for the
		// kind of fact.
		const std::string kind = file_kind.value_or("file");
		if (kind == "raw" && module.base != 0)
		{
			// The image of a flat dump is its whole file at address 0
			// (LoadImage): with another base the module's span would name
			// addresses where no byte of the file lies.
			return fail(Code::BadArgument,
				"a module with a raw file is that file at address 0: field 'base' must be \"0x0\"",
				Json{ { "base", fields.at("base") } });
		}
		Outcome<std::shared_ptr<LoadImage> > loaded = LoadImage::load(hostPath(file.value()), kind);
		if (!loaded.ok())
		{
			return loaded.error();
		}
		image = loaded.value();
		module.span = image->span();
		module.symbols = image->symbols();
		module.ifuncs = image->ifuncs();
	}
	const Outcome<std::optional<std::string>> span_given = optionalText(fields, "span");
	if (!span_given.ok())
	{
		return span_given.error();
	}
	const std::optional<std::string> span = span_given.value();
	if (span.has_value())
	{
		const auto value = parseUnsigned(span.value());
		if (!value.has_value())
		{
			return fail(Code::BadArgument, "field 'span' must be an unsigned 64-bit integer",
				Json{ { "span", span.value() } });
		}
		module.span = value.value();
	}
	else if (!image)
	{
		return fail(Code::BadArgument,
			"module '" + module.name + "' of world '" + module.world +
				"' has no span: give 'span', or a 'file' whose PT_LOAD segments set it");
	}
	const Outcome<std::optional<std::string>> reads_given = optionalText(fields, "reads");
	const Outcome<std::optional<std::string>> pointers_given = optionalText(fields, "pointers");
	if (!reads_given.ok())
	{
		return reads_given.error();
	}
	if (!pointers_given.ok())
	{
		return pointers_given.error();
	}
	module.reads = reads_given.value().value_or("");
	module.pointers = pointers_given.value().value_or("");
	module.bytes = image;
	module.file = file.value_or("");
	// "symbols_from": this module is the file another world holds under the
	// same name, and that module's table answers for it. The world must hold
	// that table now; the lookup itself is made whenever the module is asked.
	if (symbols_from.has_value())
	{
		if (!hasTable(symbols_from.value(), module.name))
		{
			Json known = Json::array();
			for (const Module &other : modules_)
			{
				if (other.world == symbols_from.value())
				{
					known.push_back(Json{ { "name", other.name }, { "symbols", other.symbols.size() } });
				}
			}
			return fail(Code::TableUnknown,
				"world '" + symbols_from.value() + "' holds no symbol table for '" + module.name +
				"'; nothing was added",
				Json{ { "world", symbols_from.value() }, { "module", module.name }, { "known", std::move(known) },
					{ "hint", "the world named in 'symbols_from' holds the file of this module under the "
						  "same name, as a module with a 'file': give that module first" } });
		}
		module.symbols_from = symbols_from.value();
	}

	// One module of a name in a world. What is there with the same numbers
	// stays as it is, with its bytes: a second import of the same maps
	// changes nothing. What is there with other numbers is not replaced
	// behind the caller's back: the addresses of another run are another
	// world's.
	Json replaced = Json();
	const auto existing = std::find_if(modules_.begin(), modules_.end(),
		[&](const Module &other) { return other.world == module.world && other.name == module.name; });
	if (existing != modules_.end())
	{
		Json there = Json{ { "base", hexOf(existing->base) },
			{ "span", hexOf(existing->span) },
			{ "source", existing->source } };
		if (!existing->file.empty())
		{
			there["file"] = existing->file;
		}
		const bool same = existing->base == module.base && existing->span == module.span;
		if (same)
		{
			there["world"] = existing->world;
			there["name"] = existing->name;
			there["symbols"] = existing->symbols.size();
			there["already_there"] = true;
			return there;
		}
		if (!replace)
		{
			Json given = Json{ { "base", hexOf(module.base) }, { "span", hexOf(module.span) }, { "source", module.source } };
			if (!module.file.empty())
			{
				given["file"] = module.file;
			}
			return fail(Code::ModuleExists,
				"world '" + module.world + "' has '" + module.name + "' as base " + hexOf(existing->base) +
				" span " + hexOf(existing->span) + " already (" + shortSource(existing->source) +
				"); this one says base " + hexOf(module.base) + " span " + hexOf(module.span) +
				". A module is one mapping, and the addresses of another run are another world's: "
				"name another \"world\", or give \"replace\": true to put these numbers in their place",
				Json{ { "world", module.world }, { "name", module.name }, { "there", there }, { "given", given } });
		}
		replaced = std::move(there);
		modules_.erase(existing);
	}
	modules_.push_back(module);

	Json out = Json{ { "world", module.world },
		{ "name", module.name },
		{ "base", hexOf(module.base) },
		{ "span", hexOf(module.span) },
		{ "symbols", module.symbols.size() },
		{ "source", module.source } };
	if (image)
	{
		out["file"] = image->path();
		out["bytes"] = image->describe();
	}
	if (!module.reads.empty())
	{
		out["reads"] = module.reads;
	}
	if (!module.symbols_from.empty())
	{
		out["symbols_from"] = module.symbols_from;
	}
	if (!replaced.is_null())
	{
		out["replaced"] = std::move(replaced);
	}
	return out;
}

std::optional<Json> AddressBook::moduleIn(const std::string &world, const std::string &name) const
{
	for (const Module &module : modules_)
	{
		if (module.world == world && module.name == name)
		{
			Json out = Json{ { "base", hexOf(module.base) }, { "span", hexOf(module.span) }, { "source", module.source } };
			if (!module.file.empty())
			{
				out["file"] = module.file;
			}
			return out;
		}
	}
	return std::nullopt;
}

bool AddressBook::hasTable(const std::string &table, const std::string &name) const
{
	for (const Module &module : modules_)
	{
		if (module.world == table && module.name == name && !module.symbols.empty())
		{
			return true;
		}
	}
	return false;
}

void AddressBook::addInMemoryModule(const std::string &world, const std::string &name, uint64_t base,
	uint64_t span, const std::string &source, std::shared_ptr<ByteSource> bytes,
	std::map<std::string, std::pair<uint64_t, uint64_t> > symbols, std::string pointers, std::string reads,
	std::set<std::string> ifuncs)
{
	Module module;
	module.world = world;
	module.name = name;
	module.base = base;
	module.span = span;
	module.source = source;
	module.bytes = std::move(bytes);
	module.symbols = std::move(symbols);
	module.pointers = std::move(pointers);
	module.reads = std::move(reads);
	module.ifuncs = std::move(ifuncs);
	modules_.erase(std::remove_if(modules_.begin(), modules_.end(),
			  [&](const Module &other) {
				  return other.world == module.world && other.name == module.name;
			  }),
		modules_.end());
	modules_.push_back(std::move(module));
}

Outcome<Json> AddressBook::addLiveModule(const std::string &world, const std::string &name, uint64_t base,
	uint64_t span, const std::string &source, std::shared_ptr<ByteSource> bytes,
	std::map<std::string, std::pair<uint64_t, uint64_t> > symbols, std::set<std::string> ifuncs)
{
	const auto existing = std::find_if(modules_.begin(), modules_.end(),
		[&](const Module &other) { return other.world == world && other.name == name; });
	if (existing != modules_.end())
	{
		Json there = Json{ { "base", hexOf(existing->base) }, { "span", hexOf(existing->span) }, { "source", existing->source } };
		if (!existing->file.empty())
		{
			there["file"] = existing->file;
		}
		return fail(Code::ModuleExists,
			"world '" + world + "' has '" + name + "' already, as base " + hexOf(existing->base) + " span " +
			hexOf(existing->span) + " (" + shortSource(existing->source) +
			"): a world holds one live instance, and what it holds is not replaced. Prepare the "
			"instance under another \"world\", or let this one go first (dd_case_destroy)",
			Json{ { "world", world }, { "name", name }, { "there", there },
				{ "given", Json{ { "base", hexOf(base) }, { "span", hexOf(span) }, { "source", source } } } });
	}
	Module module;
	module.world = world;
	module.name = name;
	module.base = base;
	module.span = span;
	module.source = source;
	module.bytes = std::move(bytes);
	module.symbols = std::move(symbols);
	module.ifuncs = std::move(ifuncs);
	module.live = true;
	modules_.push_back(std::move(module));
	return Json{ { "world", world },
		{ "name", name },
		{ "base", hexOf(base) },
		{ "span", hexOf(span) },
		{ "symbols", modules_.back().symbols.size() },
		{ "source", source },
		{ "live", true } };
}

size_t AddressBook::modulesIn(const std::string &world) const
{
	return static_cast<size_t>(std::count_if(modules_.begin(), modules_.end(),
		[&](const Module &module) { return module.world == world; }));
}

size_t AddressBook::removeWorld(const std::string &world)
{
	const size_t before = modules_.size() + ranges_.size() + facts_.size();
	modules_.erase(std::remove_if(modules_.begin(), modules_.end(),
			  [&](const Module &module) { return module.world == world; }),
		modules_.end());
	ranges_.erase(std::remove_if(ranges_.begin(), ranges_.end(),
			[&](const Range &range) { return range.world == world; }),
		ranges_.end());
	for (auto fact = facts_.begin(); fact != facts_.end();)
	{
		// A fact of the world: one that says so, or one whose value is an
		// address of it.
		fact = fact->second.world == world || fact->second.value.world == world ? facts_.erase(fact) : std::next(fact);
	}
	return before - (modules_.size() + ranges_.size() + facts_.size());
}

Outcome<Json> AddressBook::addRange(const Json &fields)
{
	Range range;
	const Outcome<std::string> name = requireText(fields, "name");
	if (!name.ok())
	{
		return name.error();
	}
	const Outcome<std::string> module = requireText(fields, "module");
	if (!module.ok())
	{
		return module.error();
	}
	const Outcome<std::string> source = requireText(fields, "source");
	if (!source.ok())
	{
		return source.error();
	}
	const Outcome<uint64_t> start = numberField(fields, "start");
	if (!start.ok())
	{
		return start.error();
	}
	const Outcome<uint64_t> size = numberField(fields, "size");
	if (!size.ok())
	{
		return size.error();
	}
	range.name = name.value();
	range.module = module.value();
	range.source = source.value();
	range.start = start.value();
	range.size = size.value();
	const Outcome<std::optional<std::string>> range_world = optionalText(fields, "world");
	if (!range_world.ok())
	{
		return range_world.error();
	}
	range.world = range_world.value().value_or("");
	if (range.size == 0)
	{
		return fail(Code::BadArgument, "range '" + range.name + "' has size 0");
	}
	if (findModules(range.world, range.module).empty())
	{
		return fail(Code::ModuleUnknown, "range '" + range.name + "' names a module that has no fact",
			Json{ { "module", range.module }, { "world", range.world } });
	}
	ranges_.erase(std::remove_if(ranges_.begin(), ranges_.end(),
		      [&](const Range &other) { return other.name == range.name; }),
		ranges_.end());
	ranges_.push_back(range);
	return Json{ { "name", range.name },
		{ "module", range.module },
		{ "start", hexOf(range.start) },
		{ "end", hexOf(range.start + range.size) },
		{ "source", range.source } };
}

Outcome<Json> AddressBook::setFact(const Json &fields)
{
	Fact fact;
	const Outcome<std::string> name = requireText(fields, "name");
	if (!name.ok())
	{
		return name.error();
	}
	const Outcome<std::string> expression = requireText(fields, "value");
	if (!expression.ok())
	{
		return expression.error();
	}
	const Outcome<std::string> source = requireText(fields, "source");
	if (!source.ok())
	{
		return source.error();
	}
	Outcome<Value> value = eval(expression.value());
	if (!value.ok())
	{
		return fail(Code::BadValue,
			"the value of fact '" + name.value() + "' does not evaluate: " + value.error().message,
			value.error().detail);
	}
	fact.name = name.value();
	fact.value = value.value();
	fact.source = source.value();
	// A fact may be a live instance's; then it goes with the instance.
	const Outcome<std::optional<std::string>> fact_world = optionalText(fields, "world");
	if (!fact_world.ok())
	{
		return fact_world.error();
	}
	fact.world = fact_world.value().value_or("");
	facts_[fact.name] = fact;
	return describeFact(fact.name);
}

Outcome<Json> AddressBook::describeFact(const std::string &name) const
{
	const auto found = facts_.find(name);
	if (found == facts_.end())
	{
		return fact(name).error();
	}
	Json out;
	if (found->second.value.is_address)
	{
		// The fact in every notation, so a value typed in one can be checked
		// against the others before it is used.
		Outcome<Json> identity = describe(found->second.value);
		if (!identity.ok())
		{
			return identity.error();
		}
		out = identity.value();
	}
	else
	{
		out = Json{ { "value", hexOf(found->second.value.number) },
			{ "decimal", decimalOf(found->second.value.number) } };
	}
	out["name"] = name;
	out["source"] = found->second.source;
	if (!found->second.world.empty())
	{
		out["world"] = found->second.world;
	}
	return out;
}

Outcome<Json> AddressBook::loadFile(const std::string &path)
{
	std::ifstream in(path);
	if (!in.is_open())
	{
		return fail(Code::FileUnreadable, "cannot open " + path, Json{ { "path", path } });
	}
	Json document;
	try
	{
		in >> document;
	}
	catch (const Json::exception &error)
	{
		return fail(Code::BadJson, path + " is not JSON: " + error.what(), Json{ { "path", path } });
	}
	if (!document.is_object())
	{
		return fail(Code::BadJson, path + " must hold a JSON object", Json{ { "path", path } });
	}
	// Everything or nothing: what was there is put back when an entry is
	// wrong, so that a file with one bad entry answers with nothing of it.
	const std::vector<Module> modules_before = modules_;
	const std::vector<Range> ranges_before = ranges_;
	const std::map<std::string, Fact> facts_before = facts_;
	const auto giveUp = [&](ToolError error) {
		modules_ = modules_before;
		ranges_ = ranges_before;
		facts_ = facts_before;
		return Outcome<Json>(std::move(error));
	};
	size_t modules = 0;
	size_t ranges = 0;
	size_t facts = 0;
	for (const char *key : { "modules", "ranges", "facts" })
	{
		const auto found = document.find(key);
		if (found == document.end())
		{
			continue;
		}
		if (!found->is_array())
		{
			return giveUp(fail(Code::BadJson, std::string("'") + key + "' must be an array", Json{ { "path", path } }));
		}
		size_t index = 0;
		for (const Json &entry : *found)
		{
			// Modules first, then ranges, then facts: each may name the ones before it.
			const std::string section(key);
			Outcome<Json> added = section == "modules" ?
				addModule(entry) :
				section == "ranges" ? addRange(entry) : setFact(entry);
			if (!added.ok())
			{
				ToolError error = added.error();
				error.message += " (in " + path + ", '" + section + "'[" + std::to_string(index) + "])";
				return giveUp(std::move(error));
			}
			section == "modules" ? ++modules : section == "ranges" ? ++ranges : ++facts;
			++index;
		}
	}
	return Json{ { "path", path },
		{ "modules", modules },
		{ "ranges", ranges },
		{ "facts", facts } };
}

Json AddressBook::saveFile() const
{
	return document(false);
}

Json AddressBook::listFacts() const
{
	return document(true);
}

std::vector<std::string> AddressBook::liveWorlds() const
{
	std::vector<std::string> out;
	for (const Module &module : modules_)
	{
		if (module.live && std::find(out.begin(), out.end(), module.world) == out.end())
		{
			out.push_back(module.world);
		}
	}
	return out;
}

Json AddressBook::document(bool with_live) const
{
	// A live world is an instance's: everything in it goes with the instance,
	// so none of it is written to a file.
	const std::vector<std::string> live = liveWorlds();
	const auto belongs_to_live = [&](const std::string &world) {
		return !with_live && std::find(live.begin(), live.end(), world) != live.end();
	};
	Json out = Json::object();
	Json modules = Json::array();
	for (const Module &module : modules_)
	{
		if (belongs_to_live(module.world))
		{
			continue;
		}
		Json entry = Json{ { "world", module.world },
			{ "name", module.name },
			{ "base", hexOf(module.base) },
			{ "span", hexOf(module.span) },
			{ "source", module.source } };
		if (module.bytes)
		{
			const auto *image = dynamic_cast<const LoadImage *>(module.bytes.get());
			if (image != nullptr)
			{
				// The path as it was given, not the server's own spelling of it.
				entry["file"] = module.file.empty() ? image->path() : module.file;
				entry["file_kind"] = image->kind();
			}
		}
		if (!module.reads.empty())
		{
			entry["reads"] = module.reads;
		}
		if (!module.pointers.empty())
		{
			entry["pointers"] = module.pointers;
		}
		if (!module.symbols_from.empty())
		{
			entry["symbols_from"] = module.symbols_from;
		}
		if (module.live)
		{
			entry["live"] = true;
		}
		modules.push_back(std::move(entry));
	}
	Json ranges = Json::array();
	for (const Range &range : ranges_)
	{
		if (belongs_to_live(range.world))
		{
			continue;
		}
		ranges.push_back(Json{ { "name", range.name },
			{ "module", range.module },
			{ "start", hexOf(range.start) },
			{ "size", hexOf(range.size) },
			{ "source", range.source },
			{ "world", range.world } });
	}
	Json facts = Json::array();
	for (const auto &[name, fact] : facts_)
	{
		if (belongs_to_live(fact.world) || (fact.value.is_address && belongs_to_live(fact.value.world)))
		{
			continue;
		}
		std::string value = fact.value.is_address ?
			(fact.value.world.empty() ? "" : "@" + fact.value.world + ":") + fact.value.module +
				"+" + hexOf(fact.value.number) :
			hexOf(fact.value.number);
		Json entry = Json{ { "name", name }, { "value", value }, { "source", fact.source } };
		if (!fact.world.empty())
		{
			entry["world"] = fact.world;
		}
		facts.push_back(std::move(entry));
	}
	out["modules"] = std::move(modules);
	out["ranges"] = std::move(ranges);
	out["facts"] = std::move(facts);
	return out;
}

// --- resolving

const Module *AddressBook::ownTable(const Module &module) const
{
	if (!module.symbols.empty())
	{
		return &module;
	}
	if (module.symbols_from.empty())
	{
		return nullptr;
	}
	// Looked up as it is asked for, so that it follows a table that is
	// replaced and vanishes with one that is removed.
	for (const Module &other : modules_)
	{
		if (other.world == module.symbols_from && other.name == module.name && !other.symbols.empty())
		{
			return &other;
		}
	}
	return nullptr;
}

std::vector<const Module *> AddressBook::findModules(const std::string &world, const std::string &name) const
{
	std::vector<const Module *> out;
	for (const Module &module : modules_)
	{
		if (module.name == name && (world.empty() || module.world == world))
		{
			out.push_back(&module);
		}
	}
	return out;
}

Outcome<Value> AddressBook::moduleAddress(const std::string &world, const std::string &name,
	uint64_t offset) const
{
	if (findModules(world, name).empty())
	{
		std::vector<const Module *> all;
		std::set<std::string> similar;
		for (const Module &module : modules_)
		{
			all.push_back(&module);
			if (module.name.find(name) != std::string::npos && similar.size() < 12)
			{
				similar.insert(module.name);
			}
		}
		Json names = Json::array();
		for (const std::string &candidate : similar)
		{
			names.push_back(candidate);
		}
		return fail(Code::ModuleUnknown,
			"no module named '" + name + "'" + (world.empty() ? "" : " in world '" + world + "'"),
			Json{ { "module", name }, { "world", world }, { "similar", names }, { "known", knownModules(all) } });
	}
	// Without a world the offset is that of every world's module. When they
	// are not one library it is one offset in each of two files, which is no
	// place: the world has to be named.
	if (world.empty() && !oneLibrary(name))
	{
		return ambiguousModule(name);
	}
	return Value{ offset, true, world, name };
}

bool AddressBook::oneLibrary(const std::string &name) const
{
	// The table that answers for each module of that name; two that disagree
	// are two libraries.
	std::vector<const Module *> tables;
	for (const Module &module : modules_)
	{
		if (module.name == name)
		{
			const Module *table = ownTable(module);
			if (table != nullptr)
			{
				tables.push_back(table);
			}
		}
	}
	for (const Module *table : tables)
	{
		for (const Module *other : tables)
		{
			if (table != other && table->symbols != other->symbols)
			{
				return false;
			}
		}
	}
	return true;
}

ToolError AddressBook::ambiguousModule(const std::string &name) const
{
	// Which worlds hold which library under that name. Worlds whose tables
	// say the same hold one library, whichever world's module carries it; a
	// world whose module has no table is listed as not saying.
	std::vector<const Module *> group_tables;
	Json libraries = Json::array();
	for (const Module &module : modules_)
	{
		if (module.name != name)
		{
			continue;
		}
		const Module *table = ownTable(module);
		size_t group = group_tables.size();
		for (size_t i = 0; i < group_tables.size(); ++i)
		{
			const bool same = table == nullptr ? group_tables[i] == nullptr :
				group_tables[i] != nullptr && group_tables[i]->symbols == table->symbols;
			if (same)
			{
				group = i;
				break;
			}
		}
		if (group == group_tables.size())
		{
			group_tables.push_back(table);
			libraries.push_back(Json{ { "table", table != nullptr ? Json(table->world) : Json() },
				{ "symbols", table != nullptr ? Json(table->symbols.size()) : Json() },
				{ "source", table != nullptr ? Json(shortSource(table->source)) : Json() },
				{ "worlds", Json::array() } });
		}
		libraries.at(group).at("worlds").push_back(module.world);
	}
	return fail(Code::AmbiguousModule,
		"the modules named '" + name + "' are not one library: their symbol tables disagree (a device's "
		"libc and a ROM's are two files). An offset without a world would be one place in each of them; "
		"name the world, as @device:" + name + "+0x…",
		Json{ { "module", name }, { "libraries", std::move(libraries) } });
}

Outcome<Value> AddressBook::locate(const std::string &world, uint64_t absolute) const
{
	std::vector<const Module *> of_world;
	for (const Module &module : modules_)
	{
		if (module.world != world)
		{
			continue;
		}
		of_world.push_back(&module);
		if (absolute >= module.base && absolute - module.base < module.span)
		{
			return Value{ absolute - module.base, true, world, module.name };
		}
	}
	return fail(Code::NotInModule, hexOf(absolute) + " is not inside any module of world '" + world + "'",
		Json{ { "world", world },
			{ "absolute", hexOf(absolute) },
			{ "known", knownModules(of_world) },
			{ "meaning",
				"a heap or stack pointer, or a module without a fact yet: no file holds bytes "
				"for it, and reading a static image at this address would be a guess" } });
}

Outcome<Value> AddressBook::symbolAddress(const std::string &world, const std::string &name,
	const std::string &symbol) const
{
	const std::vector<const Module *> modules = findModules(world, name);
	if (modules.empty())
	{
		return moduleAddress(world, name, 0);
	}
	std::set<std::string> similar;
	const auto noteSimilar = [&](const Module &module) {
		for (const auto &[candidate, value_and_size] : module.symbols)
		{
			if (candidate.find(symbol) != std::string::npos && similar.size() < 12)
			{
				similar.insert(candidate);
			}
		}
	};
	const auto unknown = [&]() {
		Json candidates = Json::array();
		for (const std::string &candidate : similar)
		{
			candidates.push_back(candidate);
		}
		return fail(Code::SymbolUnknown, "module '" + name + "' defines no symbol '" + symbol + "'",
			Json{ { "module", name }, { "symbol", symbol }, { "similar", candidates } });
	};
	// A world whose module has a table of its own, its symbols or those of the
	// module "symbols_from" names, is answered from it and only from it: that
	// is the file that was mapped there.
	if (!world.empty())
	{
		const Module *own = ownTable(*modules.front());
		if (own != nullptr)
		{
			const auto found = own->symbols.find(symbol);
			if (found != own->symbols.end())
			{
				return Value{ found->second.first, true, world, name };
			}
			noteSimilar(*own);
			return unknown();
		}
	}
	// The module of the world asked for has no table (one imported from a
	// maps without "symbols_from"), or no world is named: a library is the
	// same file wherever it was mapped, so another world's table serves. When
	// the tables disagree they are two libraries (the device's libc and a
	// ROM's): nothing is picked.
	bool found_any = false;
	uint64_t value = 0;
	Json tables = Json::array();
	for (const Module *module : findModules("", name))
	{
		const Module *from = ownTable(*module);
		if (from == nullptr)
		{
			continue;
		}
		const auto found = from->symbols.find(symbol);
		if (found == from->symbols.end())
		{
			noteSimilar(*from);
			tables.push_back(Json{ { "world", module->world }, { "source", shortSource(module->source) }, { "value", Json() } });
			continue;
		}
		tables.push_back(Json{ { "world", module->world }, { "source", shortSource(module->source) }, { "value", hexOf(found->second.first) } });
		if (!found_any)
		{
			found_any = true;
			value = found->second.first;
		}
		else if (found->second.first != value)
		{
			return fail(Code::AmbiguousSymbol,
				"the symbol tables of module '" + name + "' disagree on '" + symbol +
				"': they are not one library. Name the world whose file you mean, as @" +
				module->world + ":" + name + "!" + symbol,
				Json{ { "module", name }, { "symbol", symbol }, { "tables", tables } });
		}
	}
	if (!found_any)
	{
		return unknown();
	}
	// The same symbol at the same offset in two libraries is still two places.
	if (world.empty() && !oneLibrary(name))
	{
		return ambiguousModule(name);
	}
	return Value{ value, true, world, name };
}

Outcome<Value> AddressBook::fact(const std::string &name) const
{
	const auto found = facts_.find(name);
	if (found == facts_.end())
	{
		Json candidates = Json::array();
		for (const auto &[candidate, fact] : facts_)
		{
			if (candidate.find(name) != std::string::npos && candidates.size() < 12)
			{
				candidates.push_back(candidate);
			}
		}
		return fail(Code::FactUnknown, "no fact named '" + name + "'",
			Json{ { "fact", name }, { "similar", candidates }, { "count", facts_.size() } });
	}
	return found->second.value;
}

Outcome<Value> AddressBook::eval(const std::string &expression) const
{
	return Evaluator(*this, expression).run();
}

std::string AddressBook::ifuncAt(const Value &place) const
{
	if (!place.is_address)
	{
		return {};
	}
	for (const Module *module : findModules(place.world, place.module))
	{
		for (const std::string &name : module->ifuncs)
		{
			const auto found = module->symbols.find(name);
			if (found != module->symbols.end() && found->second.first == place.number)
			{
				return name;
			}
		}
	}
	return {};
}

std::vector<AddressBook::Source> AddressBook::sourcesFor(const std::string &name,
	const std::string &world) const
{
	std::vector<Source> out;
	for (const Module &module : modules_)
	{
		if (module.name != name || (!world.empty() && module.world != world))
		{
			continue;
		}
		const Module *holder = module.bytes ? &module : nullptr;
		// A world holding no bytes names one that does.
		if (holder == nullptr && !module.reads.empty())
		{
			const std::vector<const Module *> readers = findModules(module.reads, name);
			if (!readers.empty() && readers.front()->bytes)
			{
				holder = readers.front();
			}
		}
		if (holder == nullptr)
		{
			continue;
		}
		// The same bytes named twice (a world reading another that is asked
		// for too) are one source.
		if (std::none_of(out.begin(), out.end(),
				[holder](const Source &source) { return source.first == holder; }))
		{
			out.emplace_back(holder, holder->bytes);
		}
	}
	return out;
}

Outcome<uint64_t> AddressBook::absolute(const Value &value) const
{
	if (!value.is_address)
	{
		return fail(Code::NotAnAddress,
			hexOf(value.number) +
				" is a number, not an address: an address is written module+offset or @world:0x…");
	}
	if (value.world.empty())
	{
		return fail(Code::BadArgument,
			value.module + "+" + hexOf(value.number) + " names no world: an offset without a world is a place in "
			                                                   "each world that has the module, and so no one address; name the world",
			Json{ { "module", value.module }, { "offset", hexOf(value.number) } });
	}
	const std::vector<const Module *> here = findModules(value.world, value.module);
	if (here.empty())
	{
		// Reached only when the module's fact was replaced after this value
		// was made; the lookup says which modules there are.
		return moduleAddress(value.world, value.module, value.number).error();
	}
	const Module &module = *here.front();
	if (value.number >= module.span)
	{
		return fail(Code::NotInModule,
			value.module + "+" + hexOf(value.number) + " is beyond the span " + hexOf(module.span) + " of module '" +
				value.module + "' in world '" + value.world + "': it is inside no module of the world",
			Json{ { "world", value.world },
				{ "module", value.module },
				{ "offset", hexOf(value.number) },
				{ "span", hexOf(module.span) } });
	}
	return module.base + value.number;
}

Outcome<Json> AddressBook::describe(const Value &value) const
{
	if (!value.is_address)
	{
		return fail(Code::NotAnAddress,
			hexOf(value.number) +
				" is a number, not an address: an address is written module+offset or @world:0x…");
	}
	const std::vector<const Module *> named = findModules("", value.module);
	if (named.empty())
	{
		// Reached only when the module's fact was replaced after this value
		// was made; the lookup says which modules there are.
		return moduleAddress(value.world, value.module, value.number).error();
	}
	const std::vector<const Module *> here = value.world.empty() ?
		named :
		findModules(value.world, value.module);
	if (here.empty())
	{
		return moduleAddress(value.world, value.module, value.number).error();
	}
	// Without a world the place is the same offset in every world's module,
	// which is no one place when those are not one library.
	if (value.world.empty() && !oneLibrary(value.module))
	{
		return ambiguousModule(value.module);
	}
	// The table the place is read with: the asked world's own when it has
	// one, else the first world's that has one. A world whose own table
	// names another symbol at this offset holds another library.
	const Module *reference = value.world.empty() ? nullptr : ownTable(*here.front());
	for (const Module *module : named)
	{
		if (reference == nullptr)
		{
			reference = ownTable(*module);
		}
	}
	const auto reference_symbol = reference != nullptr ?
		symbolAt(*reference, value.number) :
		std::optional<std::pair<std::string, uint64_t> >();

	Json out = Json::object();
	out["module"] = value.module;
	out["offset"] = hexOf(value.number);
	out["offset_decimal"] = decimalOf(value.number);

	// The same place in every world that has the module, or the reason a
	// world has nothing there.
	Json worlds = Json::object();
	for (const Module *module : named)
	{
		Json entry = Json::object();
		// The defined symbol the place is in. The table is this world's own
		// when its module has one (its symbols, or those of the module
		// "symbols_from" names); a module without one is shown through another
		// world's only when every table that could serve names the same symbol
		// here: two that disagree are two libraries, the device's libc and a
		// ROM's.
		const Module *table = ownTable(*module);
		bool tables_disagree = false;
		if (table == nullptr)
		{
			for (const Module *other : named)
			{
				const Module *other_table = ownTable(*other);
				if (other_table == nullptr)
				{
					continue;
				}
				if (table == nullptr)
				{
					table = other_table;
					continue;
				}
				const auto first = symbolAt(*table, value.number);
				const auto next = symbolAt(*other_table, value.number);
				if (first.has_value() != next.has_value() || (first.has_value() && first->first != next->first))
				{
					tables_disagree = true;
					table = nullptr;
					break;
				}
			}
		}
		std::optional<std::pair<std::string, uint64_t> > symbol;
		if (table != nullptr)
		{
			symbol = symbolAt(*table, value.number);
		}
		// A world whose table names another symbol here, or none, holds another
		// library (the device's libc and a ROM's are two files): its address
		// at this offset is another place, and is not given as this one.
		const bool another_library = table != nullptr && reference != nullptr && table != reference &&
			(symbol.has_value() != reference_symbol.has_value() ||
			 (symbol.has_value() && symbol->first != reference_symbol->first));
		if (another_library)
		{
			entry["another_library"] = "this world's " + value.module + " is another library: at this offset lies " +
				(symbol.has_value() ? symbol->first : std::string("no defined symbol")) + ", where " +
				reference->world + "'s has " +
				(reference_symbol.has_value() ? reference_symbol->first : std::string("no defined symbol")) +
				". The offset is not a place in it";
		}
		else if (value.number < module->span)
		{
			entry["absolute"] = hexOf(module->base + value.number);
			entry["decimal"] = decimalOf(module->base + value.number);
		}
		else
		{
			entry["outside"] = "beyond the module's span " + hexOf(module->span) +
				" in this world: nothing here holds bytes for it";
		}
		if (symbol.has_value())
		{
			entry["symbol"] = symbol->first;
			entry["symbol_offset"] = hexOf(symbol->second);
			entry["symbol_from"] = table->world;
			// An IFUNC's value is the resolver's address: a pointer to the
			// symbol at run time is one of its implementations.
			if (table->ifuncs.count(symbol->first) != 0)
			{
				entry["ifunc"] = "the symbol's value is its resolver's address; a pointer to it at "
						 "run time is one of its implementations, not this address";
			}
		}
		else if (tables_disagree)
		{
			entry["symbol_tables"] = "the symbol tables that could serve this world disagree here: two "
						 "libraries, not one. Name the world whose file you mean";
		}
		entry["source"] = shortSource(module->source);
		worlds[module->world] = std::move(entry);
	}
	out["worlds"] = std::move(worlds);

	Json ranges = Json::array();
	for (const Range &range : ranges_)
	{
		const bool same_world = range.world.empty() || value.world.empty() || range.world == value.world;
		if (range.module == value.module && same_world && value.number >= range.start &&
		    value.number - range.start < range.size)
		{
			ranges.push_back(range.name);
		}
	}
	out["ranges"] = std::move(ranges);

	// The place in its own world as one number; the worlds above say where it
	// is in each of them, and why a world has nothing there.
	const Outcome<uint64_t> at = absolute(value);
	if (at.ok())
	{
		out["world"] = value.world;
		out["absolute"] = hexOf(at.value());
		out["decimal"] = decimalOf(at.value());
	}

	// What lies there, when a world holds the bytes.
	const std::vector<Source> sources = sourcesFor(value.module, value.world);
	if (!sources.empty())
	{
		// Every world that holds the place is read; when they disagree, both
		// are shown instead of one being picked for the caller. The worlds
		// may end at different places (a file's segments end where a dump
		// goes on), so only what they both hold has to be the same.
		Json views = Json::object();
		size_t common = kHintBytes;
		bool differ = false;
		std::vector<uint8_t> first;
		for (size_t i = 0; i < sources.size(); ++i)
		{
			std::vector<uint8_t> data = sources[i].second->read(sources[i].first->base + value.number, kHintBytes);
			if (i == 0)
			{
				first = data;
			}
			Json view = Json::object();
			view["source"] = sources[i].second->describe();
			const auto zero = std::find(data.begin(), data.end(), 0);
			const std::string text(data.begin(), zero);
			if (zero != data.end() && readsAsText(text))
			{
				view["cstring"] = printable(text);
			}
			else if (!data.empty())
			{
				view["first_bytes"] = hexBytes(data, 0, 16);
			}
			const size_t shared = std::min(data.size(), first.size());
			if (!std::equal(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(shared), first.begin()))
			{
				differ = true;
				view["first_bytes"] = hexBytes(data, 0, 16);
			}
			common = std::min(common, data.size());
			views[sources[i].first->world] = std::move(view);
		}
		Json hint = Json::object();
		if (sources.size() == 1)
		{
			hint = std::move(views.begin().value());
		}
		else
		{
			if (differ)
			{
				views[sources.front().first->world]["first_bytes"] = hexBytes(first, 0, 16);
			}
			hint["worlds"] = std::move(views);
			hint["same"] = !differ;
			hint["common"] = hexOf(common);
		}
		out["hint"] = std::move(hint);
	}
	return out;
}

// --- bytes

Outcome<Json> AddressBook::read(const Value &value, const std::string &as, uint64_t count) const
{
	if (!value.is_address)
	{
		return fail(Code::NotAnAddress,
			hexOf(value.number) +
				" is a number, not an address: an address is written module+offset or @world:0x…");
	}
	// Bytes of a place without a world are read from every world's module:
	// not one place when those are not one library.
	if (value.world.empty() && !oneLibrary(value.module))
	{
		return ambiguousModule(value.module);
	}
	const std::vector<Source> sources = sourcesFor(value.module, value.world);
	if (sources.empty())
	{
		Json known = Json::array();
		for (const Module *module : findModules(value.world, value.module))
		{
			known.push_back(Json{ { "world", module->world },
				{ "bytes", module->bytes ? module->bytes->describe() : "" },
				{ "reads", module->reads } });
		}
		return fail(Code::NoBytes, "no world holds bytes for module '" + value.module + "'",
			Json{ { "module", value.module },
				{ "world", value.world },
				{ "modules", known },
				{ "hint", "a module gets bytes from a 'file', or from the world its 'reads' names" } });
	}
	// The bytes at module offset `offset` from every source, in their order.
	using Data = std::vector<std::vector<uint8_t> >;
	const auto fetch = [&](uint64_t offset, size_t size) {
		Data datas;
		for (const Source &source : sources)
		{
			datas.push_back(source.second->read(source.first->base + offset, size));
		}
		return datas;
	};
	// The source holding the most of the place, or sources.size() when none
	// holds a byte of it. A source that ends before the place says nothing
	// about it.
	const auto longestOf = [](const Data &datas) {
		size_t longest = datas.size();
		for (size_t i = 0; i < datas.size(); ++i)
		{
			if (!datas[i].empty() && (longest == datas.size() || datas[i].size() > datas[longest].size()))
			{
				longest = i;
			}
		}
		return longest;
	};

	// Which source answers is decided at the place itself.
	const Data probe = fetch(value.number, 1);
	const size_t used = longestOf(probe);
	if (used == sources.size())
	{
		Json known = Json::array();
		for (const Source &source : sources)
		{
			known.push_back(Json{ { "world", source.first->world }, { "source", source.second->describe() } });
		}
		return fail(Code::Unreadable, "no bytes at " + value.module + "+" + hexOf(value.number),
			Json{ { "module", value.module },
				{ "offset", hexOf(value.number) },
				{ "world", value.world },
				{ "sources", known },
				{ "hint", "the place lies past what every world holds of the module" } });
	}
	const Module &owner = *sources[used].first;
	const ByteSource &bytes = *sources[used].second;
	const uint64_t at = owner.base + value.number;

	Json out = Json::object();
	Outcome<Json> identity = describe(value);
	out["address"] = identity.ok() ? identity.value() : Json{ { "module", value.module }, { "offset", hexOf(value.number) } };
	Json origin = Json::object();
	origin["world"] = owner.world;
	origin["source"] = bytes.describe();
	// The other worlds that hold the place too; where they hold different
		// bytes the read below is refused.
	Json others = Json::array();
	for (size_t i = 0; i < sources.size(); ++i)
	{
		if (i != used && !probe[i].empty())
		{
			others.push_back(Json{ { "world", sources[i].first->world }, { "source", sources[i].second->describe() } });
		}
	}
	if (!others.empty())
	{
		origin["also_holds"] = std::move(others);
	}
	out["bytes"] = std::move(origin);
	// What every source holds of the place must be the same. The sources may
	// end at different places, so what lies beyond the shortest is not
	// compared; what they all hold and is not the same is two things, and the
	// caller names the world. Returns the index of the source that holds the
	// most, the one the read answers from. (The caller saw that one holds a
	// byte of the place.)
	const auto agree = [&](const Data &datas, uint64_t offset) -> Outcome<size_t> {
		const size_t longest = longestOf(datas);
		size_t shared = datas[longest].size();
		for (const std::vector<uint8_t> &data : datas)
		{
			if (!data.empty())
			{
				shared = std::min(shared, data.size());
			}
		}
		for (size_t i = 0; i < datas.size(); ++i)
		{
			if (i == longest || datas[i].empty() ||
			    std::equal(datas[i].begin(), datas[i].begin() + static_cast<std::ptrdiff_t>(shared),
				    datas[longest].begin()))
			{
				continue;
			}
			Json views = Json::object();
			for (size_t view = 0; view < datas.size(); ++view)
			{
				views[sources[view].first->world] = Json{ { "source", sources[view].second->describe() },
					{ "bytes", hexBytes(datas[view], 0, kDifferingBytes) } };
			}
			return fail(Code::AmbiguousSource,
				"the worlds hold different bytes at " + value.module + "+" + hexOf(offset) +
					": the place is one of two things (a dump may be patched where the file is "
					"not, or hold runtime data); name the world, as @" +
					sources[longest].first->world + ":" + value.module + "+" + hexOf(offset),
				Json{ { "module", value.module }, { "offset", hexOf(offset) }, { "worlds", views } });
		}
		return longest;
	};
	// A source that ends where the read starts has nothing there.
	const auto unreadable = [&](const char *what) {
		return fail(Code::Unreadable,
			std::string("no bytes for ") + what + " at " + value.module + "+" + hexOf(value.number),
			Json{ { "module", value.module },
				{ "offset", hexOf(value.number) },
				{ "world", owner.world },
				{ "source", bytes.describe() } });
	};

	if (as == "cstring")
	{
		Data datas = fetch(value.number, kMaxCString);
		// What a source holds of the string ends at its NUL. What follows the
		// NUL is other data and may differ between the worlds.
		for (std::vector<uint8_t> &data : datas)
		{
			const auto zero = std::find(data.begin(), data.end(), 0);
			if (zero != data.end())
			{
				data.erase(zero + 1, data.end());
			}
		}
		Outcome<size_t> common = agree(datas, value.number);
		if (!common.ok())
		{
			return common.error();
		}
		// The string starts here, never earlier: these are the bytes from the
		// address to the NUL. A source may end before the NUL (a segment
		// ends); the one holding the most holds the whole string.
		const std::vector<uint8_t> &most = datas[longestOf(datas)];
		const bool cut = most.empty() || most.back() != 0;
		const size_t length = most.size() - (cut ? 0 : 1);
		const std::string text(most.begin(), most.begin() + static_cast<std::ptrdiff_t>(length));
		out["value"] = printable(text);
		out["length"] = length;
		out["cut"] = cut;

		// When the byte before the address is not a NUL, the address is
		// inside a longer string, and a reader who takes the buffer for the
		// string reads more than the pointer says.
		if (value.number > 0)
		{
			const size_t back = static_cast<size_t>(std::min<uint64_t>(value.number, kMaxEnclosing));
			const uint64_t from = value.number - back;
			Data befores = fetch(from, back);
			const size_t holding = longestOf(befores);
			Outcome<size_t> agreed = holding < befores.size() ? agree(befores, from) : Outcome<size_t>(holding);
			if (!agreed.ok())
			{
				return agreed.error();
			}
			const std::vector<uint8_t> before = holding < befores.size() ? befores[holding] : std::vector<uint8_t>();
			if (!before.empty() && before.back() != 0)
			{
				size_t last_nul = before.size();
				for (size_t i = before.size(); i-- > 0;)
				{
					if (before[i] == 0)
					{
						last_nul = i;
						break;
					}
				}
				const bool start_found = last_nul != before.size();
				const size_t inside = start_found ? before.size() - last_nul - 1 : before.size();
				Json enclosing = Json::object();
				enclosing["inside_offset"] = hexOf(inside);
				enclosing["start_found"] = start_found;
				const std::string head(before.end() - static_cast<std::ptrdiff_t>(inside), before.end());
				enclosing["value"] = printable(head + text);
				Value start = value;
				start.number = value.number - inside;
				Outcome<Json> start_identity = describe(start);
				enclosing["start"] = start_identity.ok() ?
					start_identity.value() :
					Json{ { "offset", hexOf(start.number) } };
				out["enclosing"] = std::move(enclosing);
			}
		}
		return out;
	}

	if (as == "pointer")
	{
		// Whose addresses a pointer is are those of the world asked for. With
		// several worlds holding the bytes there is no one answer (a file
		// holds the link-time value, a dump the one of its run), so the
		// world is named.
		if (sources.size() > 1)
		{
			Json views = Json::object();
			for (const Source &source : sources)
			{
				const Module &holder = *source.first;
				views[holder.world] = Json{ { "source", source.second->describe() },
					{ "pointers_are", holder.pointers.empty() ? holder.world : holder.pointers } };
			}
			return fail(Code::AmbiguousSource,
				"more than one world holds bytes for module '" + value.module +
					"', and a pointer is an address of one world; name it, as @" +
					sources.front().first->world + ":" + value.module + "+" + hexOf(value.number),
				Json{ { "module", value.module },
					{ "offset", hexOf(value.number) },
					{ "worlds", views } });
		}
		const Module &requesting = value.world.empty() ?
			owner :
			*findModules(value.world, value.module).front();
		std::string pointer_world = requesting.pointers.empty() ? requesting.world : requesting.pointers;
		if (pointer_world.empty())
		{
			pointer_world = owner.pointers.empty() ? owner.world : owner.pointers;
		}
		const std::vector<uint8_t> data = bytes.read(at, 8);
		if (data.size() != 8)
		{
			return unreadable("8 bytes of a pointer");
		}
		const uint64_t pointed = littleEndian(data, 0, 8);
		out["value"] = hexOf(pointed);
		out["decimal"] = decimalOf(pointed);
		out["pointer_world"] = pointer_world;
		Outcome<Value> target = locate(pointer_world, pointed);
		Outcome<Json> described = target.ok() ? describe(target.value()) : Outcome<Json>(target.error());
		// A pointer into a heap is not an error in the reading; it is what
		// the pointer is, and it is reported as that.
		out["points_to"] = described.ok() ? Json(described.value()) : Json(described.error().message);
		return out;
	}

	const size_t width = as == "u8" ? 1 : as == "u16" ? 2 : as == "u32" ? 4 : as == "u64" ? 8 : 0;
	if (width != 0)
	{
		const size_t wanted = static_cast<size_t>(std::min<uint64_t>(count, kMaxValues));
		Data datas = fetch(value.number, wanted * width);
		Outcome<size_t> longest = agree(datas, value.number);
		if (!longest.ok())
		{
			return longest.error();
		}
		const std::vector<uint8_t> &data = datas[longest.value()];
		Json values = Json::array();
		for (size_t i = 0; i + width <= data.size(); i += width)
		{
			const uint64_t number = littleEndian(data, i, width);
			values.push_back(Json{ { "offset", hexOf(value.number + i) },
				{ "hex", hexOf(number) },
				{ "decimal", decimalOf(number) } });
		}
		if (values.empty())
		{
			return unreadable("a value");
		}
		const size_t read = values.size();
		out["values"] = std::move(values);
		out["count"] = read;
		out["truncated"] = read < wanted;
		return out;
	}

	if (as == "bytes")
	{
		const size_t size = static_cast<size_t>(std::min<uint64_t>(count, kMaxBytes));
		Data datas = fetch(value.number, size);
		Outcome<size_t> longest = agree(datas, value.number);
		if (!longest.ok())
		{
			return longest.error();
		}
		const std::vector<uint8_t> data = datas[longest.value()];
		if (data.empty())
		{
			return unreadable("bytes");
		}
		// Rows of sixteen, by module offset so that they mean the same in
		// every world. The first row starts at the offset asked for, not at
		// an aligned one before it.
		Json rows = Json::array();
		for (size_t i = 0; i < data.size(); i += 16)
		{
			rows.push_back(Json{ { "offset", hexOf(value.number + i) },
				{ "hex", hexBytes(data, i, 16) },
				{ "ascii", printable(std::string(data.begin() + static_cast<std::ptrdiff_t>(i),
					  data.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(i + 16, data.size())))) } });
		}
		out["rows"] = std::move(rows);
		out["size"] = data.size();
		out["truncated"] = data.size() < size;
		return out;
	}

	return fail(Code::BadArgument,
		"'as' must be cstring, pointer, bytes, u8, u16, u32 or u64; got '" + as + "'",
		Json{ { "as", as } });
}

} // namespace duckemu::mcp
