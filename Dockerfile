FROM node:18-slim
WORKDIR /app
# copy backend package and install
COPY backend/package.json ./backend/package.json
WORKDIR /app/backend
RUN npm ci --production
# copy backend and frontend into the image
COPY backend/ /app/backend/
COPY frontend/ /app/frontend/
WORKDIR /app/backend
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node","index.js"]
